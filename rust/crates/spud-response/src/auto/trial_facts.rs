//! Read-only facts for shadow guest decisions. Only the receiver's independently
//! configured node roster and case-to-registry binding identify a report source.
//! The transport must authenticate each source before storing its bytes.
use super::decide::LeaseCounts;
use serde::{Deserialize, Serialize};
use spud_proto::{Rejected, Sha256Hex, strict::Limits};
use std::collections::BTreeMap;

pub const SCHEMA: &str = "spudguard.executor-trial-facts.v1";
pub const MAX_REPORT_BYTES: usize = 2048;
/// Match the executor's guardian-ready observation window.
pub const MAX_AGE_S: i64 = 5;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub target_id: String,
    pub home_node: String,
    pub target_sha256: Sha256Hex,
    pub registry_sha256: Sha256Hex,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sources {
    /// Every armable node in the site's pinned qualification, and its qualification digest.
    pub nodes: BTreeMap<String, Sha256Hex>,
    /// The manager's enrolled agent id to its independently provisioned registry identity.
    pub agents: BTreeMap<String, Binding>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub schema: String,
    pub node: String,
    pub qualification_sha256: Sha256Hex,
    pub roster_sha256: Sha256Hex,
    pub target_id: String,
    pub home_node: String,
    pub registry_sha256: Sha256Hex,
    pub target_sha256: Sha256Hex,
    pub observed_at: i64,
    /// Verified target-specific readback on the home node.
    pub target_contained: bool,
    /// Counts include outstanding executor reservations even before dispatch.
    pub leased_here: u32,
    pub contained_here: u32,
    pub target_incidents: u32,
    pub target_reserved_seconds: u32,
}

fn invalid() -> Rejected {
    Rejected::new("trial_facts_unknown")
}

/// Order-independent commitment to the complete set of reporting nodes.
pub fn roster_digest<'a>(nodes: impl Iterator<Item = &'a String>) -> Result<Sha256Hex, Rejected> {
    let mut roster = Vec::new();
    for node in nodes {
        if roster.len() >= 64 {
            return Err(invalid());
        }
        spud_proto::types::text::token(node, 63)?;
        roster.push(node);
    }
    roster.sort_unstable();
    if roster.is_empty() || roster.windows(2).any(|pair| pair.first() == pair.last()) {
        return Err(invalid());
    }
    spud_proto::digest(&roster).map_err(|_| invalid())
}

impl Sources {
    /// Read exactly one report from the authenticated source for each configured node.
    /// No policy, verdict or target is accepted from the reporting transport.
    pub fn for_trial(
        &self,
        agent: &str,
        now: impl FnOnce() -> i64,
        mut read: impl FnMut(&str, &str) -> Result<Vec<u8>, Rejected>,
    ) -> Result<(bool, LeaseCounts), Rejected> {
        let binding = self.agents.get(agent).ok_or_else(invalid)?;
        if self.agents.len() > 256 || !self.nodes.contains_key(&binding.home_node) {
            return Err(invalid());
        }
        let roster = roster_digest(self.nodes.keys())?;
        let mut counts =
            LeaseCounts { leased_lab: 0, contained_on_node: 0, target_incidents_today: 0, target_lease_secs_today: 0 };
        let mut busy = false;
        let (mut oldest, mut newest) = (i64::MAX, i64::MIN);
        for (node, pin) in &self.nodes {
            let raw = read(node, &binding.target_id)?;
            let report: Report = spud_proto::from_slice(
                &raw,
                &Limits {
                    max_bytes: MAX_REPORT_BYTES,
                    max_depth: 2,
                    max_container_items: 16,
                    max_total_values: 24,
                    max_string_bytes: 128,
                    allow_floats: false,
                },
            )
            .map_err(|_| invalid())?;
            let home = node == &binding.home_node;
            if report.schema != SCHEMA
                || &report.node != node
                || &report.qualification_sha256 != pin
                || report.roster_sha256 != roster
                || report.registry_sha256 != binding.registry_sha256
                || report.target_sha256 != binding.target_sha256
                || report.target_id != binding.target_id
                || report.home_node != binding.home_node
                || report.observed_at < 0
                || report.leased_here > report.contained_here
                || report.target_contained && report.contained_here == 0
                || !home
                    && (report.target_contained || report.target_incidents != 0 || report.target_reserved_seconds != 0)
            {
                return Err(invalid());
            }
            oldest = oldest.min(report.observed_at);
            newest = newest.max(report.observed_at);
            counts.leased_lab = counts.leased_lab.checked_add(report.leased_here).ok_or_else(invalid)?;
            if home {
                busy = report.target_contained;
                counts.contained_on_node = report.contained_here;
                counts.target_incidents_today = report.target_incidents;
                counts.target_lease_secs_today = report.target_reserved_seconds;
            }
        }
        let now = now();
        if newest > now || !now.checked_sub(oldest).is_some_and(|age| age <= MAX_AGE_S) {
            return Err(invalid());
        }
        Ok((busy, counts))
    }
}
