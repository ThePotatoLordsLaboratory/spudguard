//! Signed target registry and policy (QUARANTINE-AND-REMEDIATION.md §3.2, §5.3).
//!
//! - `/etc/spudguard/registry.json` and `/etc/spudguard/policy.json` are signed
//!   with K-admin **and** co-signed with K-act (namespace `registry@spudguard`).
//! - Each carries a monotonic `serial`; rollback to an older serial is refused.
//! - A change activates only after a 24 h pending period, or immediately with
//!   node-console presence.
//! - `protected` entries never appear in the eligible registry. A missing
//!   `protection` field means protected, so such a registry is refused.
//!
//! Parsing is bounded and strict ([`MAX_SIGNED_DOC_BYTES`], integers only,
//! duplicate keys rejected, unknown fields rejected).

use crate::approval::{KeyClass, SignatureVerifier, VerifiedSignature};
use crate::caps::CapsConfig;
use crate::denylist::{self, Denylist, Subject};
use serde::{Deserialize, Serialize};
use spud_proto::strict::Limits;
use spud_proto::types::text::token;
use spud_proto::types::{AssetClass, LeaseMode, Protection, QuarantineLevel, SignatureEnvelope};
use spud_proto::{Rejected, Sha256Hex, Value};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

/// Registry schema tag.
pub const REGISTRY_SCHEMA_V1: &str = "spudguard.registry.v1";
/// Policy schema tag.
pub const POLICY_SCHEMA_V1: &str = "spudguard.policy.v1";
/// Signed document byte budget.
pub const MAX_SIGNED_DOC_BYTES: usize = 1024 * 1024;
/// Pending period before a signed change activates (Q&R §5.3).
pub const PENDING_SECS: i64 = 24 * 3600;
/// Maximum targets in one registry.
pub const MAX_TARGETS: usize = 256;
/// Maximum NICs per target.
pub const MAX_NICS: usize = 8;
/// Maximum IPv4 addresses per target.
pub const MAX_IPV4: usize = 8;
/// Maximum Q1 inbound service flows per target.
pub const MAX_SERVICE_FLOWS: usize = 16;
/// Ports that are never a Q1 service allowance (management/telemetry/enrolment). Nor is DNS.
pub const PROTECTED_MGMT_PORTS: [u16; 5] = [22, 1514, 1515, 3128, 8006];

const LIMITS: Limits = Limits {
    max_bytes: MAX_SIGNED_DOC_BYTES,
    max_depth: 16,
    max_string_bytes: 64 * 1024,
    max_container_items: 4096,
    max_total_values: 200_000,
    allow_floats: false,
};

/// Recorded IPv6 use (VQ-05). Every level drops IPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6Use {
    /// No IPv6.
    None,
    /// Link-local only.
    LinkLocalOnly,
    /// IPv6 is required by the guest (recorded; no allowance ever uses it).
    Required,
}

/// L4 protocol for allowance tuples.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum L4Proto {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl L4Proto {
    /// `tcp` / `udp`.
    pub fn as_str(self) -> &'static str {
        match self {
            L4Proto::Tcp => "tcp",
            L4Proto::Udp => "udp",
        }
    }
}

/// The compiled forensic source choices (Q&R §4.3 `forensic_src`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForensicSource {
    /// Configured forensic workstation.
    Workstation,
    /// Forensic jump VM (OD-27; not built, so currently refused).
    ForensicJump,
}

/// A registry NIC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryNic {
    /// `netN` index.
    pub index: u8,
    /// Lowercase colon MAC.
    pub mac: String,
    /// Bridge (`vmbr0`; range: `vmbr90`/`vmbr91`).
    pub bridge: String,
    /// VLAN tag.
    #[serde(default)]
    pub vlan_tag: Option<u16>,
}

/// A Q1 inbound service flow from a listed LAN client.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceFlow {
    /// LAN client.
    pub client_ip: Ipv4Addr,
    /// Target's service port.
    pub port: u16,
    /// Protocol.
    pub proto: L4Proto,
}

/// Registry allowances (always narrowed again by the compiled classes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryAllowances {
    /// Forensic source for this target.
    pub forensic_src_choice: ForensicSource,
    /// Wazuh telemetry allowance (default on at Q2, OD-27).
    pub telemetry: bool,
    /// Q1 inbound service flows.
    #[serde(default)]
    pub q1_service_in: Vec<ServiceFlow>,
    /// Constrained DHCP allowance.
    pub dhcp: bool,
}

/// Remediation verb families the owner allowed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemediationFlags {
    /// File verbs.
    pub file: bool,
    /// Unit verbs.
    pub unit: bool,
    /// Account verbs.
    pub account: bool,
    /// Key verbs.
    pub key: bool,
    /// Package verbs.
    pub package: bool,
    /// Restore verbs.
    pub restore: bool,
}

/// Recovery contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryContract {
    /// Console path label.
    pub console_path: String,
    /// When the console path was last tested (unix seconds).
    #[serde(default)]
    pub console_path_tested_at: Option<i64>,
    /// When break-glass was last tested (unix seconds).
    #[serde(default)]
    pub break_glass_tested_at: Option<i64>,
    /// Whether the owner must be present.
    pub owner_present_required: bool,
}

/// A registry entry (Q&R §5.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryTarget {
    /// Stable target identifier.
    pub target_id: String,
    /// Class (`pve-qemu` / `pve-lxc` only for the bridge enforcer).
    pub class: AssetClass,
    /// Cluster (`mini`) or standalone host.
    pub cluster_or_host: String,
    /// VMID.
    pub vmid: u32,
    /// Guest name (as in the live config).
    pub name: String,
    /// SMBIOS UUID (QEMU).
    #[serde(default)]
    pub smbios_uuid: Option<String>,
    /// Home node.
    pub home_node: String,
    /// Nodes the target may run on (all must be armable).
    pub allowed_nodes: Vec<String>,
    /// NICs.
    pub nics: Vec<RegistryNic>,
    /// IPv4 addresses.
    pub ipv4: Vec<Ipv4Addr>,
    /// IPv6 use (recorded).
    pub ipv6_use: Ipv6Use,
    /// Whether the guest uses DHCP.
    pub dhcp: bool,
    /// The DHCP reservation (required when `dhcp`).
    #[serde(default)]
    pub dhcp_reservation: Option<Ipv4Addr>,
    /// Wazuh agent ID.
    #[serde(default)]
    pub wazuh_agent_id: Option<String>,
    /// UniFi zone label.
    #[serde(default)]
    pub unifi_zone: Option<String>,
    /// Protection (missing = protected = refused).
    #[serde(default)]
    pub protection: Protection,
    /// Levels the owner opted in.
    pub levels: Vec<QuarantineLevel>,
    /// Modes the owner opted in.
    pub modes: Vec<LeaseMode>,
    /// Maximum lease seconds (≤ 3600).
    pub max_lease_s: u32,
    /// Daily lease budget seconds.
    pub daily_lease_budget_s: u32,
    /// Allowances.
    pub allowances: RegistryAllowances,
    /// Remediation verb families.
    #[serde(default)]
    pub remediation_allowed: RemediationFlags,
    /// Recovery contract.
    pub recovery_contract: RecoveryContract,
}

fn is_lan(addr: Ipv4Addr) -> bool {
    crate::denylist::site()
        .internal_networks
        .iter()
        .filter_map(|s| s.parse::<ipnet::Ipv4Net>().ok())
        .any(|n| n.contains(&addr))
}

fn unique<T: Ord + Clone>(items: &[T]) -> bool {
    items.iter().cloned().collect::<BTreeSet<_>>().len() == items.len()
}

impl RegistryTarget {
    /// Lowercase colon MACs of every NIC.
    pub fn macs(&self) -> Vec<String> {
        self.nics.iter().map(|n| n.mac.clone()).collect()
    }

    /// Denylist subject for this target.
    pub fn subject<'a>(&'a self, macs: &'a [String]) -> Subject<'a> {
        Subject { scope: &self.cluster_or_host, vmid: Some(self.vmid), name: &self.name, macs, ipv4: &self.ipv4 }
    }

    /// Static validation (structure and the §3.2 rules that do not need the live config).
    pub fn validate(&self) -> Result<(), Rejected> {
        token(&self.target_id, 64).map_err(|_| Rejected::new("invalid_target_id"))?;
        token(&self.name, 128).map_err(|_| Rejected::new("invalid_target_name"))?;
        if !matches!(self.class, AssetClass::PveQemu | AssetClass::PveLxc) {
            return Err(Rejected::new("registry_class_unsupported"));
        }
        if !self.protection.may_contain() {
            return Err(Rejected::new("registry_protected_entry"));
        }
        if denylist::canonical_scope(&self.cluster_or_host).is_none() {
            return Err(Rejected::new("registry_scope_unknown"));
        }
        if self.allowed_nodes.is_empty() || self.allowed_nodes.len() > 6 || !unique(&self.allowed_nodes) {
            return Err(Rejected::new("registry_allowed_nodes"));
        }
        if self.allowed_nodes.iter().any(|n| !denylist::is_armable_node(n)) {
            return Err(Rejected::new("node_never_armed"));
        }
        if !self.allowed_nodes.contains(&self.home_node) {
            return Err(Rejected::new("registry_home_node"));
        }
        if self.protection == Protection::Range
            && (!denylist::RANGE_VMIDS.contains(&self.vmid)
                || self.allowed_nodes.iter().any(|n| !n.eq_ignore_ascii_case(&denylist::site().range_node)))
        {
            return Err(Rejected::new("registry_range_placement"));
        }
        if self.protection != Protection::Range && denylist::RANGE_VMIDS.contains(&self.vmid) {
            return Err(Rejected::new("registry_range_placement"));
        }
        if self.nics.is_empty() || self.nics.len() > MAX_NICS {
            return Err(Rejected::new("registry_nics"));
        }
        let indexes: Vec<u8> = self.nics.iter().map(|n| n.index).collect();
        if !unique(&indexes) || indexes.iter().any(|i| *i >= 32) {
            return Err(Rejected::new("registry_nics"));
        }
        for nic in &self.nics {
            if denylist::unicast_mac(&nic.mac)? != nic.mac {
                return Err(Rejected::new("invalid_mac"));
            }
            let bridge_ok = match self.protection {
                Protection::Range => matches!(nic.bridge.as_str(), "vmbr90" | "vmbr91"),
                _ => nic.bridge == "vmbr0",
            };
            if !bridge_ok {
                return Err(Rejected::new("registry_bridge"));
            }
            if nic.vlan_tag.is_some_and(|t| t == 0 || t > 4094) {
                return Err(Rejected::new("registry_vlan"));
            }
        }
        if !unique(&self.macs()) {
            return Err(Rejected::new("registry_nics"));
        }
        if self.ipv4.len() > MAX_IPV4 || !unique(&self.ipv4) || self.ipv4.iter().any(|a| !is_lan(*a)) {
            return Err(Rejected::new("registry_ipv4"));
        }
        match (self.dhcp, self.dhcp_reservation) {
            (true, Some(r)) if self.ipv4.contains(&r) => {}
            (false, None) if !self.ipv4.is_empty() => {}
            _ => return Err(Rejected::new("registry_address_record")),
        }
        if self.levels.is_empty() || !unique(&self.levels) || self.levels.contains(&QuarantineLevel::Q0) {
            return Err(Rejected::new("registry_levels"));
        }
        let modes: Vec<&str> =
            self.modes.iter().map(|m| if *m == LeaseMode::Lease { "lease" } else { "hold" }).collect();
        if self.modes.is_empty() || !unique(&modes) {
            return Err(Rejected::new("registry_modes"));
        }
        if self.levels.contains(&QuarantineLevel::Q3) && !self.modes.contains(&LeaseMode::Hold) {
            return Err(Rejected::new("q3_hold_only"));
        }
        if !(1..=spud_proto::types::quarantine::MAX_LEASE_SECONDS).contains(&self.max_lease_s) {
            return Err(Rejected::new("registry_max_lease"));
        }
        if self.daily_lease_budget_s < self.max_lease_s || i64::from(self.daily_lease_budget_s) > crate::DAY_SECS {
            return Err(Rejected::new("registry_daily_budget"));
        }
        let a = &self.allowances;
        if a.dhcp && !self.dhcp {
            return Err(Rejected::new("registry_dhcp_allowance"));
        }
        if a.q1_service_in.len() > MAX_SERVICE_FLOWS || !unique(&a.q1_service_in) {
            return Err(Rejected::new("registry_service_flows"));
        }
        for flow in &a.q1_service_in {
            if !is_lan(flow.client_ip)
                || self.ipv4.contains(&flow.client_ip)
                || !denylist::is_host_address(flow.client_ip)
                || [0, crate::allowance::DNS_PORT].contains(&flow.port)
                || PROTECTED_MGMT_PORTS.contains(&flow.port)
            {
                return Err(Rejected::new("registry_service_flows"));
            }
        }
        if let Some(id) = &self.wazuh_agent_id {
            token(id, 16).map_err(|_| Rejected::new("registry_wazuh_agent_id"))?;
        }
        if self.class == AssetClass::PveQemu && self.smbios_uuid.is_none() {
            return Err(Rejected::new("registry_smbios_uuid"));
        }
        if let Some(uuid) = &self.smbios_uuid
            && (uuid.len() != 36 || uuid::Uuid::parse_str(uuid).is_err())
        {
            return Err(Rejected::new("registry_smbios_uuid"));
        }
        if let Some(zone) = &self.unifi_zone {
            token(zone, 32).map_err(|_| Rejected::new("registry_unifi_zone"))?;
        }
        spud_proto::types::text::label(&self.recovery_contract.console_path, 200)?;
        Ok(())
    }
}

/// The registry body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    /// [`REGISTRY_SCHEMA_V1`].
    pub schema: String,
    /// Monotonic serial (≥ 1).
    pub serial: u64,
    /// Unix seconds at signing (start of the pending period).
    pub signed_at: i64,
    /// Targets.
    pub targets: Vec<RegistryTarget>,
}

impl Registry {
    /// Structure checks.
    pub fn validate(&self) -> Result<(), Rejected> {
        if self.schema != REGISTRY_SCHEMA_V1 {
            return Err(Rejected::new("registry_schema"));
        }
        if self.serial == 0 || !(0..=spud_proto::types::time::MAX_TIMESTAMP_SECS).contains(&self.signed_at) {
            return Err(Rejected::new("registry_serial"));
        }
        if self.targets.len() > MAX_TARGETS {
            return Err(Rejected::new("registry_capacity"));
        }
        let ids: Vec<&str> = self.targets.iter().map(|t| t.target_id.as_str()).collect();
        let keys: Vec<(Option<String>, u32)> =
            self.targets.iter().map(|t| (denylist::canonical_scope(&t.cluster_or_host), t.vmid)).collect();
        if !unique(&ids) || !unique(&keys) {
            return Err(Rejected::new("registry_duplicate_target"));
        }
        let all_macs: Vec<String> = self.targets.iter().flat_map(|t| t.macs()).collect();
        if !unique(&all_macs) {
            return Err(Rejected::new("registry_duplicate_mac"));
        }
        for t in &self.targets {
            t.validate()?;
        }
        Ok(())
    }

    /// Look up a target.
    pub fn target(&self, target_id: &str) -> Option<&RegistryTarget> {
        self.targets.iter().find(|t| t.target_id == target_id)
    }
}

/// Owner-tunable policy (signed like the registry).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// [`POLICY_SCHEMA_V1`].
    pub schema: String,
    /// Monotonic serial.
    pub serial: u64,
    /// Unix seconds at signing.
    pub signed_at: i64,
    /// Caps (bounded by compiled ceilings).
    pub caps: CapsConfig,
    /// Holds available (R3+; testing at R0b/R1 on range/canary only).
    pub holds_enabled: bool,
    /// The R4 automatic key may act (never before R4; default false).
    pub auto_enabled: bool,
    /// UniFi slot layer enabled (Q3 only).
    pub unifi_enabled: bool,
    /// `link_down` layer enabled (Q3 only).
    pub link_down_enabled: bool,
}

impl Policy {
    /// Structure checks.
    pub fn validate(&self) -> Result<(), Rejected> {
        if self.schema != POLICY_SCHEMA_V1 {
            return Err(Rejected::new("policy_schema"));
        }
        if self.serial == 0 || !(0..=spud_proto::types::time::MAX_TIMESTAMP_SECS).contains(&self.signed_at) {
            return Err(Rejected::new("policy_serial"));
        }
        self.caps.validate()
    }
}

/// A body plus its signatures (registry or policy).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDocument {
    /// The signed object.
    pub body: Value,
    /// K-admin and K-act signatures over `digest(body)`.
    pub signatures: Vec<SignatureEnvelope>,
}

/// Whether the change is in force yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activation {
    /// In force.
    Active,
    /// Waiting for the pending period; executors announce it (Q&R §5.2).
    Pending {
        /// When it activates.
        activates_at: i64,
    },
}

/// A verified, in-force document.
#[derive(Clone, Debug, PartialEq)]
pub struct Verified<T> {
    /// The decoded body.
    pub body: T,
    /// `digest(body)`.
    pub digest: Sha256Hex,
    /// Serial.
    pub serial: u64,
    /// Signers.
    pub signers: Vec<VerifiedSignature>,
}

/// A verified registry.
pub type ActiveRegistry = Verified<Registry>;
/// A verified policy.
pub type ActivePolicy = Verified<Policy>;

/// The last accepted `(serial, digest)` of a document kind (rollback protection).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// Serial.
    pub serial: u64,
    /// Digest.
    pub digest: Sha256Hex,
}

/// Verification inputs.
pub struct DocCheck<'a> {
    /// Verifier holding the pinned K-admin and K-act keys.
    pub verifier: &'a dyn SignatureVerifier,
    /// Last accepted serial/digest.
    pub prior: Option<&'a Accepted>,
    /// Trusted current time (unix seconds).
    pub now: i64,
    /// Node-console presence (activates immediately).
    pub console_presence: bool,
}

fn verify_doc(
    doc: &SignedDocument,
    check: &DocCheck<'_>,
    serial: u64,
    signed_at: i64,
) -> Result<(Sha256Hex, Vec<VerifiedSignature>, Activation), Rejected> {
    let digest = spud_proto::digest::digest_value(&doc.body);
    if doc.signatures.len() < 2 || doc.signatures.len() > 4 {
        return Err(Rejected::new("registry_cosignature_required"));
    }
    let mut signers = Vec::with_capacity(doc.signatures.len());
    for env in &doc.signatures {
        let v = check.verifier.verify(crate::namespace::REGISTRY, &digest, env)?;
        if signers.iter().any(|s: &VerifiedSignature| s.key_id == v.key_id || s.key_identity == v.key_identity) {
            return Err(Rejected::new("registry_duplicate_signer"));
        }
        signers.push(v);
    }
    let has = |c: KeyClass| signers.iter().any(|s| s.class == c && s.user_presence && s.user_verification);
    if !(has(KeyClass::Admin) && has(KeyClass::Act)) {
        return Err(Rejected::new("registry_cosignature_required"));
    }
    if let Some(prior) = check.prior {
        if serial < prior.serial {
            return Err(Rejected::new("registry_rollback"));
        }
        if serial == prior.serial && digest != prior.digest {
            return Err(Rejected::new("registry_serial_conflict"));
        }
    }
    let activates_at = signed_at.saturating_add(PENDING_SECS);
    let unchanged = check.prior.is_some_and(|p| p.serial == serial);
    let activation = if unchanged || check.console_presence || check.now >= activates_at {
        Activation::Active
    } else {
        Activation::Pending { activates_at }
    };
    Ok((digest, signers, activation))
}

/// Parse a signed document (bounded, strict, integers only).
pub fn parse_signed(bytes: &[u8]) -> Result<SignedDocument, spud_proto::Error> {
    spud_proto::strict::from_slice(bytes, &LIMITS)
}

/// Verify a signed registry. Returns the activation state with the verified body.
pub fn verify_registry(doc: &SignedDocument, check: &DocCheck<'_>) -> Result<(ActiveRegistry, Activation), Rejected> {
    let registry: Registry = spud_proto::from_value(doc.body.clone()).map_err(|_| Rejected::new("registry_schema"))?;
    registry.validate()?;
    let (digest, signers, activation) = verify_doc(doc, check, registry.serial, registry.signed_at)?;
    let serial = registry.serial;
    Ok((Verified { body: registry, digest, serial, signers }, activation))
}

/// Verify a signed policy.
pub fn verify_policy(doc: &SignedDocument, check: &DocCheck<'_>) -> Result<(ActivePolicy, Activation), Rejected> {
    let policy: Policy = spud_proto::from_value(doc.body.clone()).map_err(|_| Rejected::new("policy_schema"))?;
    policy.validate()?;
    let (digest, signers, activation) = verify_doc(doc, check, policy.serial, policy.signed_at)?;
    let serial = policy.serial;
    Ok((Verified { body: policy, digest, serial, signers }, activation))
}

/// Eligibility = signed registry ∩ ¬compiled denylist ∩ static rules (Q&R §5.3).
/// Codes: `unknown_target`, `registry_protected_entry`, `denylist_*`, …
pub fn eligible<'a>(
    registry: &'a Registry,
    denylist: &Denylist,
    target_id: &str,
) -> Result<&'a RegistryTarget, Rejected> {
    let target = registry.target(target_id).ok_or(Rejected::new("unknown_target"))?;
    target.validate()?;
    let macs = target.macs();
    denylist.check(&target.subject(&macs))?;
    Ok(target)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::approval::tests::{TestKeys, sign_doc};

    pub(crate) fn canary() -> RegistryTarget {
        RegistryTarget {
            target_id: "canary-9901".into(),
            class: AssetClass::PveQemu,
            cluster_or_host: "cluster.example.test".into(),
            vmid: 9901,
            name: "asset44.example.test".into(),
            smbios_uuid: Some("3f1d2c4e-0000-4000-8000-000000009901".into()),
            home_node: "hv2.example.test".into(),
            allowed_nodes: vec!["hv2.example.test".into()],
            nics: vec![RegistryNic {
                index: 0,
                mac: "02:00:5e:00:53:ab".into(),
                bridge: "vmbr0".into(),
                vlan_tag: None,
            }],
            ipv4: vec![Ipv4Addr::new(192, 0, 2, 110)],
            ipv6_use: Ipv6Use::None,
            dhcp: true,
            dhcp_reservation: Some(Ipv4Addr::new(192, 0, 2, 110)),
            wazuh_agent_id: Some("027".into()),
            unifi_zone: Some("internal".into()),
            protection: Protection::Disposable,
            levels: vec![QuarantineLevel::Q1, QuarantineLevel::Q2, QuarantineLevel::Q3],
            modes: vec![LeaseMode::Lease, LeaseMode::Hold],
            max_lease_s: 1800,
            daily_lease_budget_s: 14_400,
            allowances: RegistryAllowances {
                forensic_src_choice: ForensicSource::Workstation,
                telemetry: true,
                q1_service_in: vec![ServiceFlow {
                    client_ip: Ipv4Addr::new(192, 0, 2, 76),
                    port: 443,
                    proto: L4Proto::Tcp,
                }],
                dhcp: true,
            },
            remediation_allowed: RemediationFlags::default(),
            recovery_contract: RecoveryContract {
                console_path: "hv2.example.test console".into(),
                console_path_tested_at: None,
                break_glass_tested_at: None,
                owner_present_required: true,
            },
        }
    }

    pub(crate) fn registry(serial: u64, signed_at: i64) -> Registry {
        Registry { schema: REGISTRY_SCHEMA_V1.into(), serial, signed_at, targets: vec![canary()] }
    }

    pub(crate) fn policy(serial: u64, signed_at: i64) -> Policy {
        Policy {
            schema: POLICY_SCHEMA_V1.into(),
            serial,
            signed_at,
            caps: CapsConfig::default(),
            holds_enabled: true,
            auto_enabled: false,
            unifi_enabled: false,
            link_down_enabled: false,
        }
    }

    #[test]
    fn canary_target_validates() {
        crate::denylist::enable_test_site();
        canary().validate().unwrap();
        registry(1, 0).validate().unwrap();
    }

    #[test]
    fn static_eligibility_rules() {
        crate::denylist::enable_test_site();
        type TargetMutation = Box<dyn Fn(&mut RegistryTarget)>;
        let cases: Vec<(&str, TargetMutation)> = vec![
            ("registry_protected_entry", Box::new(|t| t.protection = Protection::Protected)),
            ("registry_class_unsupported", Box::new(|t| t.class = AssetClass::Wifi)),
            (
                "node_never_armed",
                Box::new(|t| t.allowed_nodes = vec!["hv2.example.test".into(), "hv3.example.test".into()]),
            ),
            ("registry_home_node", Box::new(|t| t.home_node = "hv1.example.test".into())),
            ("registry_bridge", Box::new(|t| t.nics[0].bridge = "vmbr1".into())),
            ("mac_not_unicast", Box::new(|t| t.nics[0].mac = ["03", "00", "00", "00", "00", "01"].join(":"))),
            ("invalid_mac", Box::new(|t| t.nics[0].mac = "02:00:5E:00:53:AB".into())),
            ("registry_address_record", Box::new(|t| t.dhcp_reservation = None)),
            ("registry_levels", Box::new(|t| t.levels.push(QuarantineLevel::Q0))),
            ("q3_hold_only", Box::new(|t| t.modes = vec![LeaseMode::Lease])),
            ("registry_max_lease", Box::new(|t| t.max_lease_s = 3601)),
            ("registry_daily_budget", Box::new(|t| t.daily_lease_budget_s = 60)),
            ("registry_service_flows", Box::new(|t| t.allowances.q1_service_in[0].port = 22)),
            (
                "registry_service_flows",
                Box::new(|t| t.allowances.q1_service_in[0].client_ip = Ipv4Addr::new(8, 8, 8, 8)),
            ),
            ("registry_service_flows", Box::new(|t| t.allowances.q1_service_in[0].port = 0)),
            ("registry_service_flows", Box::new(|t| t.allowances.q1_service_in[0].port = 53)),
            ("registry_range_placement", Box::new(|t| t.protection = Protection::Range)),
            ("registry_range_placement", Box::new(|t| t.vmid = 950_001)),
            ("registry_scope_unknown", Box::new(|t| t.cluster_or_host = "elsewhere".into())),
            ("registry_ipv4", Box::new(|t| t.ipv4.push(Ipv4Addr::new(1, 1, 1, 1)))),
        ];
        for (code, change) in cases {
            let mut t = canary();
            change(&mut t);
            assert_eq!(t.validate().unwrap_err().code(), code);
        }
    }

    #[test]
    fn a_service_client_is_an_address_one_machine_can_have() {
        crate::denylist::enable_test_site();
        let with = |ip: [u8; 4]| {
            let mut t = canary();
            t.allowances.q1_service_in[0].client_ip = ip.into();
            t.validate().map_err(|e| e.code())
        };
        for ip in [
            [0, 0, 0, 0],
            [255, 255, 255, 255],
            [224, 0, 0, 1],
            [127, 0, 0, 1],
            [169, 254, 0, 1],
            [192, 0, 2, 0],
            [192, 0, 2, 255],
            [198, 51, 100, 0],
            [198, 51, 100, 255],
        ] {
            assert_eq!(with(ip), Err("registry_service_flows"), "{ip:?}");
        }
        for ip in [[198, 51, 100, 2], [198, 51, 100, 254]] {
            assert_eq!(with(ip), Ok(()), "{ip:?}");
        }
    }

    #[test]
    fn eligibility_intersects_the_denylist() {
        crate::denylist::enable_test_site();
        let mut reg = registry(1, 0);
        let mut critical_service = canary();
        critical_service.target_id = "critical_service".into();
        critical_service.vmid = 727;
        critical_service.name = "asset53.example.test".into();
        critical_service.nics[0].mac = "02:00:00:00:07:27".into();
        critical_service.allowed_nodes = vec!["hv2.example.test".into()];
        reg.targets.push(critical_service);
        reg.validate().unwrap();
        let d = Denylist::compiled();
        assert!(eligible(&reg, &d, "canary-9901").is_ok());
        assert_eq!(eligible(&reg, &d, "critical_service").unwrap_err().code(), "denylist_guest");
        assert_eq!(eligible(&reg, &d, "nobody").unwrap_err().code(), "unknown_target");
    }

    #[test]
    fn readiness_qemu_requires_a_well_formed_smbios_identity() {
        crate::denylist::enable_test_site();
        for uuid in [None, Some(""), Some("not-a-uuid"), Some("00000000000040008000000000000001")] {
            let mut t = canary();
            t.smbios_uuid = uuid.map(str::to_owned);
            assert_eq!(t.validate().unwrap_err().code(), "registry_smbios_uuid");
        }
        canary().validate().unwrap();
        let mut lxc = canary();
        lxc.class = AssetClass::PveLxc;
        lxc.smbios_uuid = None;
        lxc.validate().unwrap();
    }
    #[test]
    fn missing_protection_means_protected() {
        crate::denylist::enable_test_site();
        let mut v = spud_proto::to_value(&canary()).unwrap();
        v.as_object_mut().unwrap().remove("protection");
        let t: RegistryTarget = spud_proto::from_value(v).unwrap();
        assert_eq!(t.protection, Protection::Protected);
        assert_eq!(t.validate().unwrap_err().code(), "registry_protected_entry");
    }

    #[test]
    fn signed_registry_needs_cosignature_serial_and_pending_period() {
        crate::denylist::enable_test_site();
        let keys = TestKeys::new();
        let body = spud_proto::to_value(&registry(5, 1_000)).unwrap();
        let verifier = keys.verifier();
        let check = |prior, now, console| DocCheck { verifier: &verifier, prior, now, console_presence: console };

        // Admin alone is not enough.
        let doc = SignedDocument { body: body.clone(), signatures: vec![sign_doc(&keys.admin, "k-admin", &body)] };
        assert_eq!(
            verify_registry(&doc, &check(None, 1_000, false)).unwrap_err().code(),
            "registry_cosignature_required"
        );
        // Two signatures, same class.
        let doc = SignedDocument {
            body: body.clone(),
            signatures: vec![sign_doc(&keys.act, "k-act", &body), sign_doc(&keys.act, "k-act", &body)],
        };
        assert_eq!(verify_registry(&doc, &check(None, 1_000, false)).unwrap_err().code(), "registry_duplicate_signer");

        let doc = SignedDocument {
            body: body.clone(),
            signatures: vec![sign_doc(&keys.admin, "k-admin", &body), sign_doc(&keys.act, "k-act", &body)],
        };
        let (reg, act) = verify_registry(&doc, &check(None, 1_000, false)).unwrap();
        assert_eq!(act, Activation::Pending { activates_at: 1_000 + PENDING_SECS });
        assert_eq!(reg.serial, 5);
        let (_, act) = verify_registry(&doc, &check(None, 1_000, true)).unwrap();
        assert_eq!(act, Activation::Active);
        let (_, act) = verify_registry(&doc, &check(None, 1_000 + PENDING_SECS, false)).unwrap();
        assert_eq!(act, Activation::Active);

        // Rollback and serial conflicts.
        let newer = Accepted { serial: 6, digest: Sha256Hex::zero() };
        assert_eq!(verify_registry(&doc, &check(Some(&newer), 1_000, true)).unwrap_err().code(), "registry_rollback");
        let same = Accepted { serial: 5, digest: Sha256Hex::zero() };
        assert_eq!(
            verify_registry(&doc, &check(Some(&same), 1_000, true)).unwrap_err().code(),
            "registry_serial_conflict"
        );
        let reload = Accepted { serial: 5, digest: reg.digest.clone() };
        assert_eq!(verify_registry(&doc, &check(Some(&reload), 1_000, false)).unwrap().1, Activation::Active);

        // Tampered body.
        let mut tampered = doc.clone();
        tampered.body.as_object_mut().unwrap().insert("serial".into(), Value::from(7u64));
        assert!(verify_registry(&tampered, &check(None, 1_000, true)).is_err());
    }

    #[test]
    fn signed_document_parse_is_strict() {
        crate::denylist::enable_test_site();
        assert!(parse_signed(br#"{"body":{},"signatures":[],"body":{}}"#).is_err());
        assert!(parse_signed(br#"{"body":{"x":1.5},"signatures":[]}"#).is_err());
        assert!(parse_signed(br#"{"body":{},"signatures":[],"extra":1}"#).is_err());
        assert!(parse_signed(br#"{"body":{},"signatures":[]}"#).is_ok());
    }

    proptest::proptest! {
        #[test]
        fn parse_signed_never_panics(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
            let _ = parse_signed(&bytes);
        }
    }
}

#[cfg(test)]
mod identity_quorum_tests {
    use super::*;
    use crate::approval::tests::{TestKeys, TestVerifier, sign_doc};
    #[test]
    fn verifier_derived_same_key_identity_never_counts_twice_even_with_role_aliases() {
        crate::denylist::enable_test_site();
        let keys = TestKeys::new();
        let verifier = TestVerifier {
            keys: vec![
                ("act".into(), KeyClass::Act, keys.act.verifying_key()),
                ("alias-admin".into(), KeyClass::Admin, keys.act.verifying_key()),
            ],
        };
        let body = spud_proto::to_value(&super::tests::policy(1, 0)).unwrap();
        let doc = SignedDocument {
            signatures: vec![sign_doc(&keys.act, "act", &body), sign_doc(&keys.act, "alias-admin", &body)],
            body,
        };
        assert_eq!(
            verify_policy(&doc, &DocCheck { verifier: &verifier, prior: None, now: 100000, console_presence: false })
                .unwrap_err()
                .code(),
            "registry_duplicate_signer"
        );
    }
}
