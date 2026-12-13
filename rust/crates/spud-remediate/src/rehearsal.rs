//! Offline rehearsal custody and exact diff checks. RH-1 real-incident boots are refused.
use serde::{Deserialize, Serialize};
use spud_proto::{Rejected, Sha256Hex};
use std::collections::BTreeSet;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RehearsalTier {
    #[serde(rename = "RH-0")]
    Rh0,
    #[serde(rename = "RH-1")]
    Rh1,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VCheck {
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RehearsalReceipt {
    pub proposal_digest: Sha256Hex,
    pub target_state_digest: Sha256Hex,
    pub tier: RehearsalTier,
    pub checks: Vec<VCheck>,
    pub expected_diff: Sha256Hex,
    pub observed_diff: Sha256Hex,
    pub finished_at: i64,
    pub clone_nicless: bool,
    pub clone_never_started: bool,
    pub seeded_known_good: bool,
}
impl RehearsalReceipt {
    pub fn validate(&self, proposal: &Sha256Hex, target: &Sha256Hex, now: i64) -> Result<(), Rejected> {
        if &self.proposal_digest != proposal
            || &self.target_state_digest != target
            || self.expected_diff != self.observed_diff
        {
            return Err(Rejected::new("rehearsal_binding_mismatch"));
        }
        if now < self.finished_at || now.saturating_sub(self.finished_at) > 21600 {
            return Err(Rejected::new("rehearsal_stale"));
        }
        if self.checks.len() > 8
            || self.checks.iter().collect::<BTreeSet<_>>().len() != self.checks.len()
            || [VCheck::V1, VCheck::V2, VCheck::V6, VCheck::V7, VCheck::V8].iter().any(|v| !self.checks.contains(v))
        {
            return Err(Rejected::new("rehearsal_checks_missing"));
        }
        match self.tier {
            RehearsalTier::Rh0 if !self.clone_nicless || !self.clone_never_started => {
                Err(Rejected::new("offline_clone_custody"))
            }
            RehearsalTier::Rh1 if !self.seeded_known_good => Err(Rejected::new("real_incident_boot_refused")),
            _ => Ok(()),
        }
    }
    pub fn digest(&self) -> Result<Sha256Hex, Rejected> {
        spud_proto::digest(self).map_err(|_| Rejected::new("rehearsal_encoding"))
    }
}
/// Conservative whitelist: no passthrough, hooks, NICs or start permission in RH-0.
pub fn range_check(
    config: &std::collections::BTreeMap<String, String>,
    tier: RehearsalTier,
    seeded: bool,
    node: &str,
    vmid: u32,
) -> Result<(), Rejected> {
    if !node.eq_ignore_ascii_case("hv5.example.test") || !(950000..=950999).contains(&vmid) {
        return Err(Rejected::new("range_placement"));
    }
    if tier == RehearsalTier::Rh1 && !seeded {
        return Err(Rejected::new("real_incident_boot_refused"));
    }
    for (k, v) in config {
        if k == "net0" && tier == RehearsalTier::Rh1 {
            let fields: Vec<_> = v.split(',').collect();
            if !fields.contains(&"bridge=vmbr90") || !fields.contains(&"link_down=1") {
                return Err(Rejected::new("range_network"));
            }
            if fields.iter().any(|s| !s.starts_with("virtio=") && *s != "bridge=vmbr90" && *s != "link_down=1") {
                return Err(Rejected::new("range_network"));
            }
            continue;
        }
        // Storage volume qualification is deliberately refused until storage allowlist is supplied.
        if !matches!(
            k.as_str(),
            "name"
                | "memory"
                | "cores"
                | "sockets"
                | "cpu"
                | "scsihw"
                | "ostype"
                | "boot"
                | "agent"
                | "smbios1"
                | "vga"
                | "serial0"
                | "onboot"
        ) || k == "onboot" && v != "0"
            || k == "serial0" && v != "socket"
        {
            return Err(Rejected::new("range_config_key"));
        }
    }
    if config.get("onboot").map(String::as_str) != Some("0") {
        return Err(Rejected::new("range_onboot"));
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    #[test]
    fn real_incident_boot_and_passthrough_cannot_enter_range() {
        let config = BTreeMap::from([("onboot".into(), "0".into()), ("name".into(), "fixture".into())]);
        range_check(&config, RehearsalTier::Rh0, false, "hv5.example.test", 950001).unwrap();
        assert!(range_check(&config, RehearsalTier::Rh1, false, "hv5.example.test", 950001).is_err());
        assert!(range_check(&config, RehearsalTier::Rh0, false, "hv2.example.test", 950001).is_err());
        for (k, v) in [
            ("args", "fixture"),
            ("net0", "virtio=02:00:00:00:01:02,bridge=vmbr0"),
            ("onboot", "1"),
            ("hostpci0", "fixture"),
            ("hookscript", "fixture"),
        ] {
            let mut c = config.clone();
            c.insert(k.into(), v.into());
            assert!(range_check(&c, RehearsalTier::Rh0, false, "hv5.example.test", 950001).is_err());
        }
    }
    #[test]
    fn rehearsal_diff_clone_custody_and_age_are_bound() {
        let d = Sha256Hex::zero();
        let mut r = RehearsalReceipt {
            proposal_digest: d.clone(),
            target_state_digest: d.clone(),
            tier: RehearsalTier::Rh0,
            checks: vec![VCheck::V1, VCheck::V2, VCheck::V6, VCheck::V7, VCheck::V8],
            expected_diff: d.clone(),
            observed_diff: d.clone(),
            finished_at: 100,
            clone_nicless: true,
            clone_never_started: true,
            seeded_known_good: false,
        };
        r.validate(&d, &d, 101).unwrap();
        assert!(r.validate(&d, &d, 21701).is_err());
        r.clone_never_started = false;
        assert!(r.validate(&d, &d, 101).is_err());
        r.clone_never_started = true;
        r.observed_diff = spud_proto::digest::sha256_hex(b"unexpected");
        assert!(r.validate(&d, &d, 101).is_err());
    }
    proptest::proptest! {#[test]fn selection_parser_is_bounded_and_never_panics(raw in proptest::collection::vec(proptest::num::u8::ANY,0..5000)){let _=crate::ai::Selection::parse(&raw,&[],&[]);}#[test]fn proposal_parser_never_panics(raw in proptest::collection::vec(proptest::num::u8::ANY,0..10000)){let _=crate::proposal::RemediationProposal::parse(&raw);}}
}
