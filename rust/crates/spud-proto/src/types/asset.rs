//! Assets and targets (SPUDGUARD-PLAN.md 3.4-3.5).
//!
//! The single protection enum is `protected | daily_use | disposable | range`.
//! **Unknown hosts count as protected**: `Protection::default()` is
//! `Protected`, and an asset missing the field deserializes as protected.

use crate::reject::Rejected;
use crate::types::quarantine::QuarantineLevel;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Protection class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protection {
    /// Never eligible for automatic action; never remediated. The default.
    #[default]
    Protected,
    /// Eligible only by per-target, per-level owner opt-in.
    DailyUse,
    /// Throwaway test VMs.
    Disposable,
    /// Range VMs (hv5.example.test, VMIDs 950000-950999).
    Range,
}

impl Protection {
    /// Whether any containment may ever be considered (protected never).
    pub fn may_contain(self) -> bool {
        self != Protection::Protected
    }
}

/// Asset class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AssetClass {
    /// Proxmox QEMU guest.
    #[serde(rename = "pve-qemu")]
    PveQemu,
    /// Proxmox LXC container.
    #[serde(rename = "pve-lxc")]
    PveLxc,
    /// Physical host.
    #[serde(rename = "physical")]
    Physical,
    /// Wi-Fi / physical client.
    #[serde(rename = "wifi")]
    Wifi,
    /// Tailnet node.
    #[serde(rename = "tailnet")]
    Tailnet,
}

/// A network interface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Nic {
    /// Lowercase colon MAC.
    pub mac: String,
    /// Bridge (e.g. `vmbr0`).
    #[serde(default)]
    pub bridge: Option<String>,
    /// VLAN tag.
    #[serde(default)]
    pub vlan: Option<u16>,
    /// Zone label.
    #[serde(default)]
    pub zone: Option<String>,
}

/// Remediation verbs the owner allowed for this asset.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemediationAllowed {
    /// Catalogue verbs.
    #[serde(default)]
    pub verbs: Vec<String>,
}

/// Inventory asset (`/etc/spudguard/inventory.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    /// Stable host identifier.
    pub host_id: String,
    /// Wazuh agent ID while the host runs a Wazuh agent.
    #[serde(default)]
    pub wazuh_agent_id: Option<String>,
    /// Class.
    pub class: AssetClass,
    /// Proxmox node / cluster member.
    #[serde(default)]
    pub node: Option<String>,
    /// VMID (never used alone as a key).
    #[serde(default)]
    pub vmid: Option<u32>,
    /// NICs.
    #[serde(default)]
    pub nics: Vec<Nic>,
    /// IPv4 addresses.
    #[serde(default)]
    pub ipv4: Vec<Ipv4Addr>,
    /// IPv6 addresses.
    #[serde(default)]
    pub ipv6: Vec<Ipv6Addr>,
    /// Protection (missing = protected).
    #[serde(default)]
    pub protection: Protection,
    /// Levels the owner opted this asset into.
    #[serde(default)]
    pub allowed_levels: Vec<QuarantineLevel>,
    /// Maximum lease seconds for this asset.
    #[serde(default)]
    pub max_lease_s: Option<u32>,
    /// Whether holds are allowed.
    #[serde(default)]
    pub holds_allowed: bool,
    /// Allowed remediation verbs.
    #[serde(default)]
    pub remediation_allowed: RemediationAllowed,
    /// Recovery path description label.
    #[serde(default)]
    pub recovery_path: Option<String>,
    /// Other enforcers on the host (e.g. fail2ban).
    #[serde(default)]
    pub other_enforcers: Vec<String>,
}

impl Asset {
    /// Shape checks. Protected assets must not carry opt-ins.
    pub fn validate(&self) -> Result<(), Rejected> {
        crate::types::text::token(&self.host_id, 120).map_err(|_| Rejected::new("invalid_host_id"))?;
        for nic in &self.nics {
            let normalized = crate::types::text::normalize_mac(&nic.mac)?;
            if normalized != nic.mac {
                return Err(Rejected::new("invalid_mac"));
            }
        }
        if self.protection == Protection::Protected
            && (!self.allowed_levels.is_empty() || self.holds_allowed || !self.remediation_allowed.verbs.is_empty())
        {
            return Err(Rejected::new("protected_asset_opt_in"));
        }
        if self.allowed_levels.contains(&QuarantineLevel::Q0) {
            return Err(Rejected::new("invalid_allowed_level"));
        }
        Ok(())
    }

    /// True if any address or MAC of this asset matches.
    pub fn matches_mac(&self, mac: &str) -> bool {
        crate::types::text::normalize_mac(mac).is_ok_and(|m| self.nics.iter().any(|n| n.mac == m))
    }
}

/// A containment/remediation target as referenced by plans and manifests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// Registry target identifier.
    pub target_id: String,
    /// Inventory host.
    pub host_id: String,
    /// Node.
    pub node: String,
    /// VMID, for guests.
    pub vmid: Option<u32>,
    /// MACs (lowercase colon form).
    pub macs: Vec<String>,
    /// Protection at plan time.
    pub protection: Protection,
}
