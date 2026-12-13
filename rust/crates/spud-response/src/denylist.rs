//! Runtime, hash-pinned protected inventory. Unknown or invalid custody refuses eligibility.
use spud_proto::{Rejected, Sha256Hex, Value};
use std::{net::Ipv4Addr, path::Path, sync::Arc};
pub const PROTECTED_PATH: &str = "/etc/spudguard/protected.json";
pub const MAX_PROTECTED_BYTES: usize = 4 * 1024 * 1024;
pub const RANGE_VMIDS: std::ops::RangeInclusive<u32> = 950_000..=950_999;
const fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

/// Qualification-owned site facts; an absent section arms nothing.
#[derive(Clone, Debug, Default, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseSite {
    pub cluster: String,
    pub internal_networks: Vec<String>,
    pub cluster_nodes: Vec<String>,
    pub armable_nodes: Vec<String>,
    pub never_armed_nodes: Vec<String>,
    pub standalone_scopes: std::collections::BTreeMap<String, Vec<String>>,
    pub range_node: String,
    pub telemetry: Option<Ipv4Addr>,
    pub forensic_workstation: Option<Ipv4Addr>,
    pub forensic_jump: Option<Ipv4Addr>,
    pub dhcp_gateway: Option<Ipv4Addr>,
    /// Further gateway addresses; site files written before this field leave it out.
    #[serde(default)]
    pub protected_gateways: Vec<Ipv4Addr>,
    /// TCP port on `telemetry` that SpudGuard's own sensor reports to, kept open for a contained
    /// guest. Left out, no such path is allowed, and the site reads and writes as it did before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensor_telemetry_port: Option<u16>,
}
impl ResponseSite {
    /// The sensor's telemetry port, if the site names one. It would open a path out of a contained
    /// guest, so never enrolment, management or DNS, nor the port the telemetry class already is.
    /// Code: `sensor_telemetry_port_invalid`.
    pub fn sensor_port(&self) -> Result<Option<u16>, Rejected> {
        use crate::{allowance, registry::PROTECTED_MGMT_PORTS};
        match self.sensor_telemetry_port {
            Some(p)
                if [0, allowance::DNS_PORT, allowance::ENROLMENT_PORT, allowance::TELEMETRY_PORT].contains(&p)
                    || PROTECTED_MGMT_PORTS.contains(&p) =>
            {
                Err(Rejected::new("sensor_telemetry_port_invalid"))
            }
            port => Ok(port),
        }
    }
    pub fn validate(&self) -> Result<(), Rejected> {
        let bad = || Rejected::new("response_site_invalid");
        if self.cluster.is_empty()
            || self.cluster_nodes.is_empty()
            || self.cluster_nodes.len() > 64
            || self.armable_nodes.iter().any(|n| !self.cluster_nodes.contains(n) || self.never_armed_nodes.contains(n))
            || self.cluster_nodes.iter().any(|n| n.is_empty() || *n != n.to_ascii_lowercase())
            // Nodes are compared in lower case: a never-armed entry written any other way
            // would match nothing and leave that node armable.
            || self.never_armed_nodes.iter().any(|n| n.is_empty() || *n != n.to_ascii_lowercase())
            || self.armable_nodes.is_empty()
            || !self.armable_nodes.contains(&self.range_node)
            // The gateway rules are derived from these: one that does not parse protects nothing.
            || self.internal_networks.iter().any(|n| n.parse::<ipnet::IpNet>().is_err())
        {
            return Err(bad());
        }
        self.sensor_port().map(|_| ())
    }
}
/// Root-only descriptor-based reader, bounded before and during allocation.
pub fn read_root_file(path: &Path, max: usize) -> Result<Vec<u8>, Rejected> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let bad = || Rejected::new("denylist_data_invalid");
    if !path.is_absolute() {
        return Err(bad());
    }
    let mut at = std::path::PathBuf::new();
    for c in path.parent().ok_or_else(bad)?.components() {
        if matches!(c, std::path::Component::ParentDir | std::path::Component::CurDir) {
            return Err(bad());
        }
        at.push(c);
        let m = std::fs::symlink_metadata(&at).map_err(|_| bad())?;
        if !m.is_dir() || m.file_type().is_symlink() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(bad());
        }
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| bad())?;
    let m = file.metadata().map_err(|_| bad())?;
    if !m.is_file()
        || m.uid() != 0
        || m.nlink() != 1
        || m.mode() & 0o444 == 0
        || m.mode() & 0o022 != 0
        || m.len() > max as u64
    {
        return Err(bad());
    }
    let mut raw = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut raw).map_err(|_| bad())?;
    if raw.len() > max {
        return Err(bad());
    }
    Ok(raw)
}
fn qualification() -> Result<Value, Rejected> {
    let bad = || Rejected::new("denylist_data_invalid");
    let c = read_root_file(Path::new("/etc/spudguard/quarantine.json"), 16384)?;
    let c = spud_proto::strict::parse(&c, &spud_proto::strict::Limits::MANIFEST).map_err(|_| bad())?;
    let q = c.get("qualification").and_then(Value::as_str).ok_or_else(bad)?;
    let pin = c.get("qualification_sha256").and_then(Value::as_str).ok_or_else(bad)?;
    let raw = read_root_file(Path::new(q), 16384)?;
    if spud_proto::digest::sha256_hex(&raw).as_str() != pin {
        return Err(bad());
    }
    spud_proto::strict::parse(&raw, &spud_proto::strict::Limits::MANIFEST).map_err(|_| bad())
}
/// Load site facts from the pinned qualification, never from request input.
pub fn site() -> ResponseSite {
    #[cfg(debug_assertions)]
    if test_enabled() {
        return fixture_site();
    }
    let result = (|| {
        let q = qualification()?;
        let v = q.get("response_site").ok_or(Rejected::new("response_site_missing"))?;
        let s: ResponseSite = spud_proto::from_slice(
            spud_proto::canonical(v).map_err(|_| Rejected::new("response_site_invalid"))?.as_bytes(),
            &spud_proto::strict::Limits::MANIFEST,
        )
        .map_err(|_| Rejected::new("response_site_invalid"))?;
        s.validate()?;
        Ok::<_, Rejected>(s)
    })();
    result.unwrap_or_default()
}
pub fn canonical_scope(scope: &str) -> Option<String> {
    let s = site();
    let lower = scope.to_ascii_lowercase();
    if !s.cluster.is_empty() && (lower == s.cluster || s.cluster_nodes.contains(&lower)) {
        return Some(s.cluster);
    }
    s.standalone_scopes.into_iter().find(|(n, a)| *n == lower || a.contains(&lower)).map(|(n, _)| n)
}
pub fn is_armable_node(node: &str) -> bool {
    let s = site();
    let node = node.to_ascii_lowercase();
    s.armable_nodes.contains(&node) && !s.never_armed_nodes.contains(&node)
}
/// True if the address is a gateway of this site; see [`net_contains_gateway_for`].
pub fn is_gateway_address(addr: Ipv4Addr) -> bool {
    net_contains_gateway(addr, 32)
}
/// [`is_gateway_address`] for a given site.
pub fn is_gateway_address_for(site: &ResponseSite, addr: Ipv4Addr) -> bool {
    net_contains_gateway_for(site, addr, 32)
}
/// Whether one machine of this site could have the address; see [`is_host_address_for`].
pub fn is_host_address(addr: Ipv4Addr) -> bool {
    is_host_address_for(&site(), addr)
}
/// False for an unspecified, broadcast, multicast, loopback or link-local address, and for the
/// first or the last one of an internal network that is wider than a /31.
pub fn is_host_address_for(site: &ResponseSite, addr: Ipv4Addr) -> bool {
    let special = addr.is_unspecified()
        || addr.is_broadcast()
        || addr.is_multicast()
        || addr.is_loopback()
        || addr.is_link_local();
    let nets = site.internal_networks.iter().filter_map(|s| s.parse::<ipnet::Ipv4Net>().ok());
    !special && !nets.filter(|n| n.prefix_len() < 31).any(|n| addr == n.network() || addr == n.broadcast())
}
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    schema: String,
    inputs: std::collections::BTreeMap<String, String>,
    assets: std::collections::BTreeMap<String, InventoryAsset>,
    gaps: Vec<String>,
    inventory_assets: Vec<InventoryAsset>,
}

#[derive(Clone, Debug, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct InventoryAsset {
    host: String,
    vmid: u32,
    name: String,
    aliases: Vec<String>,
    category: String,
    protection: String,
    macs: Vec<String>,
    ips: Vec<String>,
    cidrs: Vec<String>,
    sources: Vec<String>,
}

fn eligible_identity(a: &InventoryAsset) -> bool {
    matches!(a.protection.as_str(), "daily_use" | "disposable" | "range")
}
fn parse_registry(raw: &str) -> Result<Registry, Rejected> {
    let bad = || Rejected::new("denylist_data_invalid");
    let r: Registry = spud_proto::from_slice(raw.as_bytes(), &spud_proto::strict::Limits::IMPORT).map_err(|_| bad())?;
    if r.schema != "spudguard.protected.v1"
        || r.assets.is_empty()
        || r.assets.len() > 8192
        || r.inventory_assets.len() != r.assets.len()
        || r.inputs.is_empty()
        || r.gaps.len() > 128
        || r.inputs.values().any(|h| h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(bad());
    }
    let mut witnessed = std::collections::BTreeSet::new();
    for a in &r.inventory_assets {
        let key = format!("{}/{}", a.host, a.vmid);
        if !witnessed.insert(key.clone()) || r.assets.get(&key) != Some(a) {
            return Err(bad());
        }
    }
    for (key, a) in &r.assets {
        if *key != format!("{}/{}", a.host, a.vmid)
            || a.name.is_empty()
            || a.host.is_empty()
            || a.name != a.name.to_ascii_lowercase()
            || a.host != a.host.to_ascii_lowercase()
            || a.sources.is_empty()
            || (a.protection != "protected" && !eligible_identity(a))
        {
            return Err(bad());
        }
        if !matches!(
            a.category.as_str(),
            "hypervisor"
                | "critical_service"
                | "llm_ai"
                | "control_plane"
                | "network_control"
                | "storage"
                | "home_service"
                | "access_path"
                | "admin_device"
        ) {
            return Err(bad());
        }
        for alias in &a.aliases {
            if alias.is_empty() || *alias != alias.to_ascii_lowercase() {
                return Err(bad());
            }
        }
        for m in &a.macs {
            if spud_proto::types::text::normalize_mac(m)? != *m {
                return Err(bad());
            }
        }
        for addr in &a.ips {
            addr.parse::<std::net::IpAddr>().map_err(|_| bad())?;
        }
        for cidr in &a.cidrs {
            let net = cidr.parse::<ipnet::IpNet>().map_err(|_| bad())?;
            // Interface CIDRs are observations; the interface IP must also be covered.
            if !a.ips.contains(&net.addr().to_string()) {
                return Err(bad());
            }
        }
    }
    Ok(r)
}

#[derive(Clone, Copy, Debug)]
pub struct Subject<'a> {
    pub scope: &'a str,
    pub vmid: Option<u32>,
    pub name: &'a str,
    pub macs: &'a [String],
    pub ipv4: &'a [Ipv4Addr],
}
#[derive(Clone, Debug, Default)]
pub struct Denylist {
    registry: Option<Arc<Registry>>,
    raw_digest: Option<Sha256Hex>,
}
fn prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32u32.saturating_sub(u32::from(prefix.min(32)))) }
}

/// True if two IPv4 networks overlap.
pub fn nets_overlap(a: Ipv4Addr, a_prefix: u8, b: Ipv4Addr, b_prefix: u8) -> bool {
    let p = a_prefix.min(b_prefix).min(32);
    let m = prefix_mask(p);
    (u32::from(a) & m) == (u32::from(b) & m)
}

/// True if the network contains any gateway address of this site.
pub fn net_contains_gateway(addr: Ipv4Addr, prefix: u8) -> bool {
    net_contains_gateway_for(&site(), addr, prefix)
}

/// True if the network contains any gateway address of `site`:
///
/// * the DHCP gateway and every listed `protected_gateways` address;
/// * in an internal network of /25 to /30, its first host;
/// * in any other internal network, every address ending in `.1`.
///
/// A site that names no IPv4 network or gateway (an unreadable qualification gives one, and so
/// does a site with IPv6 networks only), and an internal network that cannot be parsed, leave the
/// gateways unknown: everything is one.
pub fn net_contains_gateway_for(site: &ResponseSite, addr: Ipv4Addr, prefix: u8) -> bool {
    let prefix = prefix.min(32);
    let mut has_ipv4_rule = site.dhcp_gateway.is_some() || !site.protected_gateways.is_empty();
    if site.dhcp_gateway.iter().chain(&site.protected_gateways).any(|gw| nets_overlap(addr, prefix, *gw, 32)) {
        return true;
    }
    let range = |a: Ipv4Addr, p: u8| {
        let start = u32::from(a) & prefix_mask(p);
        (start, start | !prefix_mask(p))
    };
    let (start, end) = range(addr, prefix);
    for network in &site.internal_networks {
        let net = match network.parse() {
            Ok(ipnet::IpNet::V4(net)) => net,
            Ok(ipnet::IpNet::V6(_)) => continue,
            Err(_) => return true,
        };
        has_ipv4_rule = true;
        let (net_start, net_end) = range(net.addr(), net.prefix_len());
        // The part of the requested network inside this internal one; none when `lo > hi`.
        let (lo, hi) = (start.max(net_start), end.min(net_end));
        if lo > hi {
            continue;
        }
        let gateway = if (25..=30).contains(&net.prefix_len()) {
            net_start | 1
        } else {
            // The first `.1` of `lo`'s block of 256. When `lo` is already past it, one of the two
            // networks is narrower than a block, and the part they share ends in this one.
            (lo & !0xff) | 1
        };
        if lo <= gateway && gateway <= hi {
            return true;
        }
    }
    !has_ipv4_rule
}

impl Denylist {
    /// Every load re-reads custody and verifies the qualification-pinned byte digest.
    /// Failure returns an unavailable list: every eligibility check refuses.
    pub fn compiled() -> Self {
        #[cfg(debug_assertions)]
        if test_enabled() {
            return Self::from_bytes(include_bytes!("../registry/example.json"), None).unwrap_or_default();
        }
        let loaded = (|| {
            let q = qualification()?;
            let pin =
                q.get("protected_sha256").and_then(Value::as_str).ok_or(Rejected::new("protected_pin_missing"))?;
            let pin = Sha256Hex::parse(pin).map_err(|_| Rejected::new("protected_pin_invalid"))?;
            Self::load(Path::new(PROTECTED_PATH), &pin)
        })();
        loaded.unwrap_or_default()
    }
    pub fn load(path: &Path, pin: &Sha256Hex) -> Result<Self, Rejected> {
        Self::from_bytes(&read_root_file(path, MAX_PROTECTED_BYTES)?, Some(pin))
    }
    fn from_bytes(raw: &[u8], pin: Option<&Sha256Hex>) -> Result<Self, Rejected> {
        let hash = spud_proto::digest::sha256_hex(raw);
        if pin.is_some_and(|p| *p != hash) {
            return Err(Rejected::new("protected_hash_mismatch"));
        }
        let text = std::str::from_utf8(raw).map_err(|_| Rejected::new("denylist_data_invalid"))?;
        Ok(Self { registry: Some(Arc::new(parse_registry(text)?)), raw_digest: Some(hash) })
    }
    pub fn check(&self, s: &Subject<'_>) -> Result<(), Rejected> {
        let r = self.registry.as_ref().ok_or(Rejected::new("denylist_data_invalid"))?;
        let scope = canonical_scope(s.scope).ok_or(Rejected::new("denylist_scope_unknown"))?;
        if scope != site().cluster {
            return Err(Rejected::new("denylist_host_scope"));
        }
        if s.vmid.is_some_and(|id| {
            r.assets.values().any(|a| {
                a.protection == "protected" && a.vmid == id && canonical_scope(&a.host).as_ref() == Some(&scope)
            })
        }) {
            return Err(Rejected::new("denylist_guest"));
        }
        if self.is_protected_name(s.name) {
            return Err(Rejected::new("denylist_name"));
        }
        for m in s.macs {
            let m = spud_proto::types::text::normalize_mac(m)?;
            if self.is_protected_mac(&m) {
                return Err(Rejected::new("denylist_mac"));
            }
        }
        if s.ipv4.iter().any(|ip| self.is_protected_ip(*ip)) {
            return Err(Rejected::new("denylist_ip"));
        }
        if !r.assets.values().any(|a| {
            eligible_identity(a)
                && Some(a.vmid) == s.vmid
                && (a.host.eq_ignore_ascii_case(s.scope) || s.scope.eq_ignore_ascii_case(&site().cluster))
        }) {
            return Err(Rejected::new("denylist_unclassified"));
        }
        Ok(())
    }
    fn protected(&self) -> impl Iterator<Item = &InventoryAsset> {
        self.registry.iter().flat_map(|r| r.assets.values()).filter(|a| a.protection == "protected")
    }
    pub fn is_protected_name(&self, name: &str) -> bool {
        let n = name.trim().to_ascii_lowercase();
        self.registry.is_none() || self.protected().any(|a| a.name == n || a.aliases.contains(&n))
    }
    pub fn is_protected_mac(&self, mac: &str) -> bool {
        let Ok(m) = spud_proto::types::text::normalize_mac(mac) else {
            return true;
        };
        self.registry.is_none() || self.protected().any(|a| a.macs.contains(&m))
    }
    pub fn is_protected_ip(&self, addr: Ipv4Addr) -> bool {
        self.check_net(addr, 32).is_err()
    }
    pub fn check_net(&self, addr: Ipv4Addr, prefix: u8) -> Result<(), Rejected> {
        if prefix > 32 {
            return Err(Rejected::new("invalid_cidr"));
        }
        if self.registry.is_none() {
            return Err(Rejected::new("denylist_data_invalid"));
        }
        // Inventory CIDRs describe interfaces, not whole protected subnets.
        // Refuse any requested network containing a protected interface address.
        let hit = self.protected().any(|a| {
            // `to_canonical`: an inventory may hold an IPv4 address in its IPv4-mapped form.
            a.ips.iter().filter_map(|s| s.parse::<std::net::IpAddr>().ok()).any(|ip| match ip.to_canonical() {
                std::net::IpAddr::V4(ip) => nets_overlap(ip, 32, addr, prefix),
                std::net::IpAddr::V6(_) => false,
            })
        });
        if hit
            || net_contains_gateway(addr, prefix)
            || nets_overlap(addr, prefix, ip(127, 0, 0, 0), 8)
            || nets_overlap(addr, prefix, ip(169, 254, 0, 0), 16)
        {
            Err(Rejected::new("denylist_ip"))
        } else {
            Ok(())
        }
    }
    pub fn to_value(&self) -> Value {
        Value::from(self.raw_digest.as_ref().map(Sha256Hex::as_str).unwrap_or("unavailable"))
    }
    pub fn digest(&self) -> Sha256Hex {
        spud_proto::digest::digest_value(&self.to_value())
    }
}
/// Unicast, non-zero, non-broadcast MAC check (lowercase colon form returned).
/// Codes: `invalid_mac`, `mac_not_unicast`.
pub fn unicast_mac(mac: &str) -> Result<String, Rejected> {
    let m = spud_proto::types::text::normalize_mac(mac)?;
    let first = m.get(..2).and_then(|h| u8::from_str_radix(h, 16).ok()).ok_or(Rejected::new("invalid_mac"))?;
    if first & 1 == 1 || m == "00:00:00:00:00:00" || m == "ff:ff:ff:ff:ff:ff" {
        return Err(Rejected::new("mac_not_unicast"));
    }
    Ok(m)
}

#[cfg(debug_assertions)]
std::thread_local! {
    static TEST_SITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TEST_SENSOR_PORT: std::cell::Cell<Option<u16>> = const { std::cell::Cell::new(None) };
}
#[cfg(debug_assertions)]
fn test_enabled() -> bool {
    cfg!(test) || TEST_SITE.get()
}
/// Explicit synthetic setup for hermetic debug test processes. No environment override.
#[cfg(debug_assertions)]
pub fn enable_test_site() {
    TEST_SITE.set(true);
}
/// The synthetic site with this sensor port, on this thread, until the guard is dropped.
#[cfg(debug_assertions)]
pub fn test_sensor_port(port: u16) -> TestSensorPort {
    enable_test_site();
    TEST_SENSOR_PORT.set(Some(port));
    TestSensorPort(())
}
#[cfg(debug_assertions)]
#[must_use]
pub struct TestSensorPort(());
#[cfg(debug_assertions)]
impl Drop for TestSensorPort {
    fn drop(&mut self) {
        TEST_SENSOR_PORT.set(None);
    }
}
#[cfg(debug_assertions)]
fn fixture_site() -> ResponseSite {
    ResponseSite {
        cluster: "cluster.example.test".into(),
        internal_networks: vec!["192.0.2.0/24".into(), "198.51.100.0/24".into()],
        cluster_nodes: (1..=6).map(|n| format!("hv{n}.example.test")).collect(),
        armable_nodes: [1, 2, 4, 5, 6].iter().map(|n| format!("hv{n}.example.test")).collect(),
        never_armed_nodes: vec!["hv3.example.test".into()],
        standalone_scopes: std::collections::BTreeMap::from([("storage.example.test".into(), vec![])]),
        range_node: "hv5.example.test".into(),
        telemetry: Some(ip(192, 0, 2, 89)),
        forensic_workstation: Some(ip(192, 0, 2, 139)),
        forensic_jump: None,
        dhcp_gateway: Some(ip(192, 0, 2, 1)),
        protected_gateways: vec![],
        sensor_telemetry_port: TEST_SENSOR_PORT.get(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn list() -> Denylist {
        Denylist::compiled()
    }
    fn subject<'a>(name: &'a str, macs: &'a [String], ipv4: &'a [Ipv4Addr]) -> Subject<'a> {
        Subject { scope: "hv2.example.test", vmid: Some(9901), name, macs, ipv4 }
    }
    #[test]
    fn every_documented_protected_guest_is_refused() {
        let d = list();
        for a in d.protected() {
            if a.vmid != 0 {
                assert!(
                    d.check(&Subject { scope: &a.host, vmid: Some(a.vmid), name: "", macs: &[], ipv4: &[] }).is_err()
                );
            }
        }
        assert!(d.protected().count() > 0);
    }
    #[test]
    fn keys_are_scope_and_vmid_never_bare_vmid() {
        let d = list();
        assert!(d.check(&subject("fixture", &[], &[])).is_ok());
        assert!(d.check(&Subject { scope: "unknown.example.test", ..subject("fixture", &[], &[]) }).is_err());
    }
    #[test]
    fn names_ips_and_gateways_are_refused() {
        let d = list();
        for a in d.protected() {
            assert!(d.is_protected_name(&a.name));
            for ip in &a.ips {
                if let Ok(ip) = ip.parse() {
                    assert!(d.is_protected_ip(ip));
                }
            }
        }
        assert!(d.is_protected_ip(ip(127, 0, 0, 1)));
        assert!(d.is_protected_ip(ip(169, 254, 1, 2)));
    }
    #[test]
    fn a_protected_address_in_ipv4_mapped_form_is_protected() {
        let raw = include_str!("../registry/example.json");
        let mapped = raw.replace("\"192.0.2.89\"", "\"::ffff:192.0.2.89\"");
        assert_ne!(raw, mapped);
        let d = Denylist::from_bytes(mapped.as_bytes(), None).unwrap();
        assert!(list().is_protected_ip(ip(192, 0, 2, 89)));
        assert!(d.is_protected_ip(ip(192, 0, 2, 89)));
        assert!(d.check_net(ip(192, 0, 2, 88), 30).is_err());
    }
    #[test]
    fn a_never_armed_node_is_written_as_it_is_compared() {
        let site = fixture_site();
        assert!(site.validate().is_ok());
        // Listed as armable too: refused when the case matches, and so it must be when not.
        for never in ["hv2.example.test", "HV2.example.test", ""] {
            let site = ResponseSite { never_armed_nodes: vec![never.into()], ..site.clone() };
            assert_eq!(site.validate().unwrap_err().code(), "response_site_invalid", "{never:?}");
        }
    }
    /// A site with these internal networks and no other gateway.
    fn gateway_site(networks: &[&str]) -> ResponseSite {
        ResponseSite { internal_networks: networks.iter().map(|n| (*n).into()).collect(), ..ResponseSite::default() }
    }
    #[test]
    fn the_first_and_last_address_of_an_internal_network_are_no_machines() {
        let host = |nets: &[&str], ip: [u8; 4]| is_host_address_for(&gateway_site(nets), ip.into());
        // Of each network that holds it, the widest too.
        let nested = ["192.0.2.0/24", "192.0.2.64/26"];
        for (last, want) in [(0, false), (255, false), (64, false), (127, false), (63, true), (128, true), (65, true)] {
            assert_eq!(host(&nested, [192, 0, 2, last]), want, "{last}");
        }
        for (ip, want) in [([198, 51, 100, 0], true), ([198, 51, 100, 255], true), ([203, 0, 113, 255], true)] {
            assert_eq!(host(&nested, ip), want, "outside them, {ip:?}");
        }
        // A /31 and a /32 have neither.
        for (net, ip) in [("192.0.2.6/31", 6), ("192.0.2.6/31", 7), ("192.0.2.9/32", 9)] {
            assert!(host(&[net], [192, 0, 2, ip]), "{net}");
        }
        assert!(!host(&["192.0.2.4/30"], [192, 0, 2, 4]) && !host(&["192.0.2.4/30"], [192, 0, 2, 7]));
        // Nowhere, however wide the site says it is.
        for ip in [[0, 0, 0, 0], [255, 255, 255, 255], [224, 0, 0, 1], [239, 1, 2, 3], [127, 0, 0, 1], [169, 254, 9, 9]]
        {
            assert!(!host(&["0.0.0.0/0"], ip) && !host(&[], ip), "{ip:?}");
        }
    }

    #[test]
    fn named_gateways_are_protected_alone_and_inside_a_network() {
        let dhcp = ResponseSite { dhcp_gateway: Some(ip(203, 0, 113, 77)), ..ResponseSite::default() };
        let listed =
            ResponseSite { protected_gateways: vec![ip(203, 0, 113, 77), ip(8, 8, 8, 8)], ..ResponseSite::default() };
        for site in [&dhcp, &listed] {
            assert!(is_gateway_address_for(site, ip(203, 0, 113, 77)));
            for (net, prefix) in
                [(ip(203, 0, 113, 76), 30), (ip(203, 0, 113, 0), 25), (ip(203, 0, 113, 0), 24), (ip(203, 0, 0, 0), 16)]
            {
                assert!(net_contains_gateway_for(site, net, prefix), "{net}/{prefix}");
            }
            for (net, prefix) in [(ip(203, 0, 113, 76), 32), (ip(203, 0, 113, 1), 32), (ip(203, 0, 113, 128), 25)] {
                assert!(!net_contains_gateway_for(site, net, prefix), "{net}/{prefix}");
            }
        }
        assert!(!is_gateway_address_for(&dhcp, ip(8, 8, 8, 8)));
        assert!(is_gateway_address_for(&listed, ip(8, 8, 8, 8)), "every listed gateway counts");
    }
    #[test]
    fn every_dot_one_of_a_wide_internal_network_is_a_gateway() {
        let site = gateway_site(&["192.0.2.0/24", "198.18.0.0/16"]);
        for gw in [ip(192, 0, 2, 1), ip(198, 18, 0, 1), ip(198, 18, 7, 1), ip(198, 18, 255, 1)] {
            assert!(is_gateway_address_for(&site, gw), "{gw}");
            for prefix in [30, 25, 24, 16, 0] {
                assert!(net_contains_gateway_for(&site, gw, prefix), "{gw}/{prefix}");
            }
        }
        // Hosts, networks that hold no `.1`, and a `.1` outside every internal network.
        for (net, prefix) in [
            (ip(192, 0, 2, 0), 32),
            (ip(192, 0, 2, 2), 32),
            (ip(192, 0, 2, 10), 32),
            (ip(192, 0, 2, 200), 32),
            (ip(198, 18, 7, 10), 32),
            (ip(198, 18, 7, 200), 32),
            (ip(198, 18, 255, 255), 32),
            (ip(192, 0, 2, 4), 30),
            (ip(192, 0, 2, 128), 25),
            (ip(198, 18, 7, 128), 25),
            (ip(203, 0, 113, 1), 32),
            (ip(203, 0, 113, 0), 24),
            (ip(198, 19, 0, 1), 32),
            (ip(198, 19, 0, 0), 16),
        ] {
            assert!(!net_contains_gateway_for(&site, net, prefix), "{net}/{prefix}");
        }
        // A network that only partly covers an internal one counts for that part alone.
        let upper = gateway_site(&["198.18.8.0/22"]);
        assert!(net_contains_gateway_for(&upper, ip(198, 18, 0, 0), 16));
        assert!(!net_contains_gateway_for(&upper, ip(198, 18, 0, 0), 21));
        assert!(is_gateway_address_for(&upper, ip(198, 18, 11, 1)));
        assert!(!is_gateway_address_for(&upper, ip(198, 18, 12, 1)));
        // The end of the address space does not wrap round.
        let last = gateway_site(&["255.255.255.0/24"]);
        assert!(is_gateway_address_for(&last, ip(255, 255, 255, 1)));
        assert!(!is_gateway_address_for(&last, ip(255, 255, 255, 255)));
    }
    #[test]
    fn the_first_host_of_a_narrow_internal_network_is_a_gateway() {
        for (network, gw) in [
            ("192.0.2.128/25", ip(192, 0, 2, 129)),
            ("192.0.2.64/26", ip(192, 0, 2, 65)),
            ("192.0.2.96/27", ip(192, 0, 2, 97)),
            ("192.0.2.200/30", ip(192, 0, 2, 201)),
            // Written with host bits set: still the network's first host.
            ("192.0.2.77/26", ip(192, 0, 2, 65)),
        ] {
            let site = gateway_site(&[network]);
            let net = Ipv4Addr::from(u32::from(gw) - 1);
            let next = Ipv4Addr::from(u32::from(gw) + 1);
            assert!(is_gateway_address_for(&site, gw), "{network}");
            assert!(net_contains_gateway_for(&site, net, 30), "{network}");
            assert!(net_contains_gateway_for(&site, net, 24), "{network}");
            assert!(!is_gateway_address_for(&site, net), "{network}");
            assert!(!is_gateway_address_for(&site, next), "{network}");
            assert!(!is_gateway_address_for(&site, ip(192, 0, 2, 1)), "{network}");
        }
        // A single address is its own network: a gateway when it is written as one.
        assert!(is_gateway_address_for(&gateway_site(&["192.0.2.1/32"]), ip(192, 0, 2, 1)));
        assert!(!is_gateway_address_for(&gateway_site(&["192.0.2.9/32"]), ip(192, 0, 2, 9)));
    }
    #[test]
    fn unknown_gateways_fail_closed() {
        let anywhere = [(ip(203, 0, 113, 200), 32), (ip(8, 8, 8, 8), 32), (ip(192, 0, 2, 0), 24), (ip(0, 0, 0, 0), 0)];
        // No site at all, and one that names things but no network or gateway.
        for site in
            [ResponseSite::default(), ResponseSite { internal_networks: vec![], dhcp_gateway: None, ..fixture_site() }]
        {
            for (net, prefix) in anywhere {
                assert!(net_contains_gateway_for(&site, net, prefix), "{net}/{prefix}");
            }
            assert!(is_gateway_address_for(&site, ip(203, 0, 113, 200)));
        }
        // A list entry that cannot be read: refused when the site is loaded, and closed if used.
        for bad in ["", "192.0.2.0", "192.0.2.0/33", "192.0.2.0/24 ", "servers", "2001:db8::/129"] {
            let site = ResponseSite { internal_networks: vec!["198.51.100.0/24".into(), bad.into()], ..fixture_site() };
            assert_eq!(site.validate().unwrap_err().code(), "response_site_invalid", "{bad:?}");
            for (net, prefix) in anywhere {
                assert!(net_contains_gateway_for(&site, net, prefix), "{bad:?} {net}/{prefix}");
            }
        }
        // An IPv6 network is readable and holds no IPv4 gateway.
        let v6 = ResponseSite { internal_networks: vec!["2001:db8::/32".into()], ..fixture_site() };
        assert!(v6.validate().is_ok());
        assert!(!is_gateway_address_for(&v6, ip(203, 0, 113, 1)));
        assert!(is_gateway_address_for(&v6, ip(192, 0, 2, 1)), "the DHCP gateway still counts");
    }
    #[test]
    fn ipv6_networks_alone_leave_the_gateways_unknown() {
        let site = |networks: &[&str], dhcp, listed: &[Ipv4Addr]| ResponseSite {
            dhcp_gateway: dhcp,
            protected_gateways: listed.to_vec(),
            ..gateway_site(networks)
        };
        let gw = ip(192, 0, 2, 1);
        for networks in [&["2001:db8::/32"][..], &["2001:db8::/32", "fd00::/8"], &["::ffff:192.0.2.0/120"]] {
            let unknown = site(networks, None, &[]);
            for (net, prefix) in [(gw, 32), (ip(0, 0, 0, 0), 0), (ip(203, 0, 113, 200), 32)] {
                assert!(net_contains_gateway_for(&unknown, net, prefix), "{networks:?} {net}/{prefix}");
            }
        }
        // One IPv4 gateway or network, in either order, is enough to know them.
        for known in [
            site(&["2001:db8::/32"], Some(gw), &[]),
            site(&["2001:db8::/32"], None, &[gw]),
            site(&["2001:db8::/32", "192.0.2.0/24"], None, &[]),
            site(&["192.0.2.0/24", "2001:db8::/32"], None, &[]),
        ] {
            assert!(is_gateway_address_for(&known, gw));
            assert!(net_contains_gateway_for(&known, ip(0, 0, 0, 0), 0));
            assert!(!is_gateway_address_for(&known, ip(192, 0, 2, 10)));
            assert!(!is_gateway_address_for(&known, ip(203, 0, 113, 1)));
        }
        // An entry that cannot be read still closes it, wherever it stands.
        for networks in [["2001:db8::/32", "servers"], ["servers", "2001:db8::/32"]] {
            assert!(is_gateway_address_for(&site(&networks, Some(gw), &[]), ip(203, 0, 113, 200)));
        }
    }
    #[test]
    fn a_site_file_without_listed_gateways_still_loads() {
        let mut v = serde_json::to_value(fixture_site()).unwrap();
        let load = |v: &serde_json::Value| {
            spud_proto::from_slice::<ResponseSite>(
                &serde_json::to_vec(v).unwrap(),
                &spud_proto::strict::Limits::MANIFEST,
            )
        };
        v.as_object_mut().unwrap().remove("protected_gateways").unwrap();
        assert!(load(&v).unwrap().protected_gateways.is_empty());
        v["protected_gateways"] = serde_json::json!(["203.0.113.77"]);
        assert_eq!(load(&v).unwrap().protected_gateways, [ip(203, 0, 113, 77)]);
        v["protected_gateways"] = serde_json::json!(["203.0.113.0/24"]);
        assert!(load(&v).is_err());
    }
    #[test]
    fn a_sensor_port_is_optional_and_never_one_that_opens_something_else() {
        let load = |v: &serde_json::Value| {
            spud_proto::from_slice::<ResponseSite>(
                &serde_json::to_vec(v).unwrap(),
                &spud_proto::strict::Limits::MANIFEST,
            )
        };
        // Left out: read, and written back as it was.
        let mut v = serde_json::to_value(fixture_site()).unwrap();
        assert!(v.get("sensor_telemetry_port").is_none());
        assert_eq!(load(&v).unwrap().sensor_port().unwrap(), None);
        for (port, ok) in [
            (8514, true),
            (1, true),
            (65535, true),
            (1513, true),
            (1516, true),
            (0, false),
            (22, false),
            (53, false),
            (1514, false),
            (1515, false),
            (3128, false),
            (8006, false),
        ] {
            v["sensor_telemetry_port"] = serde_json::json!(port);
            let site = load(&v).unwrap();
            assert_eq!(site.validate().is_ok(), ok, "{port}");
            if ok {
                assert_eq!(site.sensor_port().unwrap(), Some(port));
            } else {
                assert_eq!(site.validate().unwrap_err().code(), "sensor_telemetry_port_invalid", "{port}");
            }
        }
        for bad in [serde_json::json!(65536), serde_json::json!(-1), serde_json::json!("8514")] {
            v["sensor_telemetry_port"] = bad;
            assert!(load(&v).is_err());
        }
        v["sensor_telemetry_port"] = serde_json::json!(8514);
        v["sensor_telemetry_ports"] = serde_json::json!([8514]);
        assert!(load(&v).is_err(), "unknown fields are still refused");
    }
    #[test]
    fn the_denylist_uses_the_sites_gateways() {
        let d = list();
        // The second fixture network's gateway is in no list: only its place makes it one.
        assert!(is_gateway_address(ip(198, 51, 100, 1)));
        assert_eq!(d.check_net(ip(198, 51, 100, 1), 32).unwrap_err().code(), "denylist_ip");
        assert_eq!(d.check_net(ip(198, 51, 100, 0), 25).unwrap_err().code(), "denylist_ip");
        assert!(d.check_net(ip(198, 51, 100, 10), 32).is_ok());
        assert!(d.check_net(ip(203, 0, 113, 1), 32).is_ok());
        // One address is the network that holds only it, the gateway's neighbours included.
        for addr in (u32::from(ip(198, 51, 99, 250))..=u32::from(ip(198, 51, 101, 5))).map(Ipv4Addr::from) {
            assert_eq!(is_gateway_address(addr), net_contains_gateway(addr, 32), "{addr}");
            assert_eq!(is_gateway_address(addr), addr == ip(198, 51, 100, 1), "{addr}");
        }
    }
    #[test]
    fn cidrs_are_checked_by_containment() {
        let d = list();
        for a in d.protected() {
            for ip in &a.ips {
                if let Ok(ip) = ip.parse() {
                    assert!(d.check_net(ip, 24).is_err());
                }
            }
        }
        assert!(d.check_net(ip(0, 0, 0, 0), 0).is_err());
        assert!(d.check_net(ip(192, 0, 2, 110), 33).is_err());
    }
    #[test]
    fn nodes_and_scopes() {
        assert!(is_armable_node("hv2.example.test"));
        assert!(!is_armable_node("hv3.example.test"));
        assert_eq!(canonical_scope("hv5.example.test"), Some("cluster.example.test".into()));
    }
    #[test]
    fn mac_rules() {
        assert_eq!(unicast_mac("02:00:00:00:00:01").unwrap(), "02:00:00:00:00:01");
        for s in [&["03", "00", "00", "00", "00", "01"].join(":"), "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "invalid"]
        {
            assert!(unicast_mac(s).is_err());
        }
    }
    #[test]
    fn digest_is_stable_and_names_are_lowercase() {
        let d = list();
        assert_eq!(d.digest(), list().digest());
        for a in d.protected() {
            assert_eq!(a.name, a.name.to_ascii_lowercase());
        }
    }
    #[test]
    fn inventory_completeness_and_identity_coverage() {
        let d = list();
        let r = d.registry.as_ref().unwrap();
        assert_eq!(r.assets.len(), r.inventory_assets.len());
        for a in d.protected() {
            for m in &a.macs {
                assert!(d.is_protected_mac(m));
            }
            for n in &a.aliases {
                assert!(d.is_protected_name(n));
            }
        }
    }
    #[test]
    fn critical_assets_and_mac_only_matches() {
        let d = list();
        for a in d.protected() {
            for m in &a.macs {
                assert_eq!(
                    d.check(&subject("fixture", std::slice::from_ref(m), &[])).unwrap_err().code(),
                    "denylist_mac"
                );
            }
        }
    }
    #[test]
    fn only_authorized_exceptions_remain_eligible() {
        let d = list();
        let r = d.registry.as_ref().unwrap();
        assert_eq!(r.assets.values().filter(|a| eligible_identity(a)).count(), 3);
        for a in r.assets.values().filter(|a| eligible_identity(a)) {
            assert!(
                d.check(&Subject { scope: &a.host, vmid: Some(a.vmid), name: &a.name, macs: &a.macs, ipv4: &[] })
                    .is_ok()
            );
        }
    }
    #[test]
    fn malformed_registry_is_rejected() {
        for raw in [b"{}".as_slice(), b"null", b"{", b"{\"schema\":1,\"schema\":2}"] {
            assert!(Denylist::from_bytes(raw, None).is_err());
        }
        let raw = include_bytes!("../registry/example.json");
        let pin = spud_proto::digest::sha256_hex(b"wrong");
        assert!(Denylist::from_bytes(raw, Some(&pin)).is_err());
        let d = Denylist::default();
        assert!(d.check(&subject("fixture", &[], &[])).is_err());
        assert!(d.check_net(ip(192, 0, 2, 110), 32).is_err());
    }
    proptest::proptest! {
        #[test]
        fn check_net_never_panics(a in proptest::prelude::any::<u32>(), p in 0u8..=40) {
            let _ = list().check_net(Ipv4Addr::from(a), p);
        }
        #[test]
        fn single_address_net_agrees_with_ip_check(a in proptest::prelude::any::<u32>()) {
            let d=list(); let addr=Ipv4Addr::from(a);
            proptest::prop_assert_eq!(d.check_net(addr,32).is_err(),d.is_protected_ip(addr));
        }
        #[test]
        fn any_net_containing_a_gateway_is_refused(b in 0u8..=255,p in 0u8..=32) {
            // Every /24 of a /16, not only the two of the fixture site.
            let site=gateway_site(&["198.18.0.0/16"]);
            let gw=ip(198, 18, b,1);let net=Ipv4Addr::from(u32::from(gw)&prefix_mask(p));
            proptest::prop_assert!(net_contains_gateway_for(&site,net,p));
            for gw in [ip(192,0,2,1),ip(198,51,100,1)] {
                let net=Ipv4Addr::from(u32::from(gw)&prefix_mask(p));
                proptest::prop_assert!(list().check_net(net,p).is_err());
            }
        }
        #[test]
        fn gateway_address_is_the_single_address_network(a in proptest::prelude::any::<u32>()) {
            let addr=Ipv4Addr::from(a);
            proptest::prop_assert_eq!(is_gateway_address(addr),net_contains_gateway(addr,32));
        }
        #[test]
        fn gateway_networks_agree_with_their_addresses(b in proptest::prelude::any::<u16>(),a in proptest::prelude::any::<u16>(),near in 0u8..16,p in 20u8..=32,n in 16u8..=32) {
            // The internal network lies anywhere in the /16, not only on a `.0`. The requested one
            // differs from it in its last `16 - near` bits only, so that narrow ones often meet.
            let base=u32::from(ip(198, 18, 0,0))|u32::from(b);
            let site=gateway_site(&[&format!("{}/{n}",Ipv4Addr::from(base))]);
            let net=base^u32::from(a>>near);
            if (25..=30).contains(&n) {
                let host=Ipv4Addr::from((base&prefix_mask(n))+1);
                proptest::prop_assert!(is_gateway_address_for(&site,host));
            }
            // Counting every address of the requested network is the plain form of the rule.
            let first=net&prefix_mask(p);
            let any=(first..=first|!prefix_mask(p)).any(|x| is_gateway_address_for(&site,Ipv4Addr::from(x)));
            proptest::prop_assert_eq!(net_contains_gateway_for(&site,Ipv4Addr::from(net),p),any);
        }
    }
    #[test]
    fn private_inventory_when_present_is_strict_and_fully_protected() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../private/site/protected.json");
        let Ok(raw) = std::fs::read(p) else {
            return;
        };
        let d = Denylist::from_bytes(&raw, None).unwrap();
        for a in d.registry.as_ref().unwrap().assets.values().filter(|a| eligible_identity(a)) {
            assert!(!d.is_protected_name(&a.name));
            for m in &a.macs {
                assert!(!d.is_protected_mac(m));
            }
            for ip in &a.ips {
                if let Ok(ip) = ip.parse() {
                    assert!(!d.is_protected_ip(ip));
                }
            }
        }
        for a in d.protected() {
            assert!(d.is_protected_name(&a.name));
            for m in &a.macs {
                assert!(d.is_protected_mac(m));
            }
            for ip in &a.ips {
                if let Ok(ip) = ip.parse() {
                    assert!(d.is_protected_ip(ip));
                }
            }
        }
    }
}

#[cfg(test)]
mod file_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn protected_file_failure_cases() {
        if std::env::var_os("SPUD_PROTECTED_INNER").is_none() {
            let exe = std::env::current_exe().unwrap();
            let result = std::process::Command::new("/usr/bin/bwrap")
                .args([
                    "--unshare-user",
                    "--uid",
                    "0",
                    "--gid",
                    "0",
                    "--unshare-net",
                    "--tmpfs",
                    "/",
                    "--ro-bind",
                    "/usr",
                    "/usr",
                    "--symlink",
                    "usr/lib",
                    "/lib",
                    "--symlink",
                    // Debian's loader is in /usr/lib64; where /usr is merged further,
                    // /usr/lib64 is itself a link to lib.
                    "usr/lib64",
                    "/lib64",
                    "--dir",
                    "/fixtures",
                    "--ro-bind",
                    "/etc/hostname",
                    "/fixtures/foreign",
                    "--ro-bind",
                ])
                .arg(exe)
                .args([
                    "/test",
                    "--setenv",
                    "SPUD_PROTECTED_INNER",
                    "1",
                    "/test",
                    "--exact",
                    "denylist::file_tests::protected_file_failure_cases",
                ])
                .status()
                .unwrap();
            assert!(result.success());
            return;
        }
        let path = Path::new("/fixtures/protected.json");
        let raw = include_bytes!("../registry/example.json");
        let pin = spud_proto::digest::sha256_hex(raw);
        let check = |path: &Path, pin: &Sha256Hex| {
            assert!(Denylist::load(path, pin).is_err());
            let d = Denylist::load(path, pin).unwrap_or_default();
            assert!(
                d.check(&Subject {
                    scope: "hv2.example.test",
                    vmid: Some(9901),
                    name: "fixture",
                    macs: &[],
                    ipv4: &[]
                })
                .is_err()
            );
            assert!(d.check_net(ip(192, 0, 2, 110), 32).is_err());
        };
        check(path, &pin); // missing
        std::fs::write(path, raw).unwrap();
        assert!(Denylist::load(path, &pin).is_ok());
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o0)).unwrap();
        check(path, &pin); // unreadable custody
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let foreign_pin = spud_proto::digest::sha256_hex(&std::fs::read("/fixtures/foreign").unwrap());
        check(Path::new("/fixtures/foreign"), &foreign_pin); // wrong UID, independently host-owned inode
        check(path, &spud_proto::digest::sha256_hex(b"different"));
        std::fs::write(path, b"{}").unwrap();
        check(path, &spud_proto::digest::sha256_hex(b"{}")); // matching hash, malformed
        std::fs::write(path, vec![b' '; MAX_PROTECTED_BYTES + 1]).unwrap();
        check(path, &pin); // oversized
        std::fs::remove_file(path).unwrap();
        std::os::unix::fs::symlink("/fixtures/foreign", path).unwrap();
        check(path, &pin);
    }
}
