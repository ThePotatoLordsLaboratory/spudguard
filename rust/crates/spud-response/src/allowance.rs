//! Compiled allowance classes and per-level resolution
//! (QUARANTINE-AND-REMEDIATION.md §4.1, §4.3, §4.5).
//!
//! The executor refuses any allowance that does not fall in one of these
//! compiled classes; a signed registry can only **narrow** them. Every level
//! drops IPv6, multicast, broadcast (other than DHCP/ARP listed here), 802.1Q,
//! LLDP and anything failing the MAC/ARP/IPv4 pins. TCP 1515 is never allowed.
//!
//! | Level | Elements |
//! |---|---|
//! | Q1 | forensic SSH (one source), telemetry (if registry), DHCP (if registry), listed LAN service clients; **no DNS** |
//! | Q2 | forensic SSH, telemetry (if registry), DHCP (if registry), time-boxed `amend_allowance` tuples |
//! | Q3 | nothing (sever) |
//!
//! Telemetry is the collector's [`TELEMETRY_PORT`] and, where the site names one, the port
//! SpudGuard's own sensor reports to (`ResponseSite::sensor_telemetry_port`).
//!
//! [`AllowanceSet::digest`] is the manifest's `allowances_digest`.

use crate::denylist::{Denylist, ResponseSite, is_gateway_address, is_host_address};
use crate::registry::{ForensicSource, L4Proto, PROTECTED_MGMT_PORTS, RegistryTarget};
use spud_proto::types::QuarantineLevel;
use spud_proto::{Rejected, Sha256Hex, Value, map_of};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

/// Wazuh agent port.
pub const TELEMETRY_PORT: u16 = 1514;
/// Never allowed (enrolment is local-socket only on asset7.example.test).
pub const ENROLMENT_PORT: u16 = 1515;
/// SpudGuard apt cache (OD-33): not built, so `apt_cache` amendments are refused.
pub const APT_CACHE: Option<Ipv4Addr> = None;
/// apt-cacher port.
pub const APT_CACHE_PORT: u16 = 3142;
/// Maximum `amend_allowance` TTL (30 min, Q&R §4.5).
pub const MAX_AMEND_TTL_S: u32 = 1800;
/// Whether the agent-telemetry class is in force where the site names no sensor port (RK-44).
pub const AGENT_TELEMETRY_ENABLED: bool = false;
/// No level ever allows DNS (Q&R §4.4).
pub const DNS_PORT: u16 = 53;
/// SSH.
pub const SSH_PORT: u16 = 22;

/// Allowance class (Q&R §4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AllowanceClass {
    /// asset7.example.test tcp 1514 only.
    Telemetry,
    /// One forensic source per case.
    ForensicSrc,
    /// Q1 listed LAN clients to registered service ports.
    ServiceClient,
    /// Gateway DHCP, per-port 4/h.
    Dhcp,
    /// apt cache tcp 3142 (amend only).
    AptCache,
    /// Quarantine DNS view (future; not available).
    DnsView,
    /// SpudGuard's own sensor, to the port the site names on the collector. Off unless it does.
    AgentTelemetry,
}

impl AllowanceClass {
    /// snake_case label.
    pub fn as_str(self) -> &'static str {
        match self {
            AllowanceClass::Telemetry => "telemetry",
            AllowanceClass::ForensicSrc => "forensic_src",
            AllowanceClass::ServiceClient => "service_client",
            AllowanceClass::Dhcp => "dhcp",
            AllowanceClass::AptCache => "apt_cache",
            AllowanceClass::DnsView => "dns_view",
            AllowanceClass::AgentTelemetry => "agent_telemetry",
        }
    }
}

/// One element of the compiled sets (named after the nft sets in Q&R §3.4).
/// The port name is implied by the target and NIC; only peers appear here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Element {
    /// `arp_out`: the target may ARP for this address.
    ArpOut(Ipv4Addr),
    /// `arp_in`: accept ARP from this address.
    ArpIn(Ipv4Addr),
    /// `init_out4`: target-initiated flow (telemetry only).
    InitOut4 {
        /// Destination.
        daddr: Ipv4Addr,
        /// Protocol.
        proto: L4Proto,
        /// Destination port.
        dport: u16,
    },
    /// `reply_out4`: reply-only egress (non-SYN, dport ≥ 1024).
    ReplyOut4 {
        /// Destination.
        daddr: Ipv4Addr,
        /// Protocol.
        proto: L4Proto,
        /// Source port on the target.
        sport: u16,
    },
    /// `init_in4`: peer-initiated inbound flow.
    InitIn4 {
        /// Source.
        saddr: Ipv4Addr,
        /// Protocol.
        proto: L4Proto,
        /// Destination port on the target.
        dport: u16,
    },
    /// `reply_in4`: inbound replies to a target-initiated flow.
    ReplyIn4 {
        /// Source.
        saddr: Ipv4Addr,
        /// Protocol.
        proto: L4Proto,
        /// Source port on the peer.
        sport: u16,
    },
    /// `dhcp_out` (port only) plus `dhcp_in` from the gateway.
    Dhcp {
        /// Gateway.
        gateway: Ipv4Addr,
    },
}

impl Element {
    fn to_value(self) -> Value {
        let tuple = |set: &str, addr: Ipv4Addr, proto: Option<L4Proto>, port: Option<u16>| {
            Value::Object(map_of([
                ("set", Value::from(set)),
                ("addr", Value::from(addr.to_string())),
                ("proto", proto.map_or(Value::Null, |p| Value::from(p.as_str()))),
                ("port", port.map_or(Value::Null, Value::from)),
            ]))
        };
        match self {
            Element::ArpOut(a) => tuple("arp_out", a, None, None),
            Element::ArpIn(a) => tuple("arp_in", a, None, None),
            Element::InitOut4 { daddr, proto, dport } => tuple("init_out4", daddr, Some(proto), Some(dport)),
            Element::ReplyOut4 { daddr, proto, sport } => tuple("reply_out4", daddr, Some(proto), Some(sport)),
            Element::InitIn4 { saddr, proto, dport } => tuple("init_in4", saddr, Some(proto), Some(dport)),
            Element::ReplyIn4 { saddr, proto, sport } => tuple("reply_in4", saddr, Some(proto), Some(sport)),
            Element::Dhcp { gateway } => tuple("dhcp", gateway, Some(L4Proto::Udp), Some(67)),
        }
    }
}

/// An `amend_allowance` request (Q2 only; one compiled-class tuple; TTL ≤ 30 min).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Amendment {
    /// Class (only `apt_cache` is ever amendable).
    pub class: AllowanceClass,
    /// TTL seconds.
    pub ttl_s: u32,
}

/// The resolved, compiled allowance set for one target and level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowanceSet {
    /// Level.
    pub level: QuarantineLevel,
    /// Classes in force.
    pub classes: BTreeSet<AllowanceClass>,
    /// Elements (deduplicated, ordered).
    pub elements: BTreeSet<Element>,
}

impl AllowanceSet {
    /// Canonical description.
    pub fn to_value(&self) -> Value {
        Value::Object(map_of([
            ("level", Value::from(self.level.as_str())),
            ("classes", Value::Array(self.classes.iter().map(|c| Value::from(c.as_str())).collect())),
            ("elements", Value::Array(self.elements.iter().map(|e| e.to_value()).collect())),
        ]))
    }

    /// `allowances_digest` for the manifest.
    pub fn digest(&self) -> Sha256Hex {
        spud_proto::digest::digest_value(&self.to_value())
    }

    /// Q3 / empty.
    pub fn is_sever(&self) -> bool {
        self.elements.is_empty()
    }
}

/// Whether two addresses are taken to be on one segment.
pub fn same_24(a: Ipv4Addr, b: Ipv4Addr) -> bool {
    u32::from(a) >> 8 == u32::from(b) >> 8
}

fn gateway_of(a: Ipv4Addr) -> Ipv4Addr {
    Ipv4Addr::from((u32::from(a) & 0xffff_ff00) | 1)
}

/// The compiled forensic source address for a registry choice.
/// Code: `forensic_source_unavailable`.
pub fn forensic_source(choice: ForensicSource) -> Result<Ipv4Addr, Rejected> {
    match choice {
        ForensicSource::Workstation => {
            crate::denylist::site().forensic_workstation.ok_or(Rejected::new("forensic_source_unavailable"))
        }
        ForensicSource::ForensicJump => {
            crate::denylist::site().forensic_jump.ok_or(Rejected::new("forensic_source_unavailable"))
        }
    }
}

struct Builder<'a> {
    target_ip: Ipv4Addr,
    denylist: &'a Denylist,
    sensor_port: Option<u16>,
    set: AllowanceSet,
}

impl Builder<'_> {
    /// Add ARP reachability for a peer (on-link peer, else the target's gateway).
    fn arp(&mut self, peer: Ipv4Addr) {
        let hop = if same_24(peer, self.target_ip) { peer } else { gateway_of(self.target_ip) };
        self.set.elements.insert(Element::ArpOut(hop));
        self.set.elements.insert(Element::ArpIn(hop));
    }

    fn forensic(&mut self, src: Ipv4Addr) {
        self.set.classes.insert(AllowanceClass::ForensicSrc);
        self.set.elements.insert(Element::InitIn4 { saddr: src, proto: L4Proto::Tcp, dport: SSH_PORT });
        self.set.elements.insert(Element::ReplyOut4 { daddr: src, proto: L4Proto::Tcp, sport: SSH_PORT });
        self.arp(src);
    }

    fn telemetry(&mut self) {
        self.set.classes.insert(AllowanceClass::Telemetry);
        self.set.elements.insert(Element::InitOut4 {
            daddr: crate::denylist::site().telemetry.unwrap_or(Ipv4Addr::UNSPECIFIED),
            proto: L4Proto::Tcp,
            dport: TELEMETRY_PORT,
        });
        self.set.elements.insert(Element::ReplyIn4 {
            saddr: crate::denylist::site().telemetry.unwrap_or(Ipv4Addr::UNSPECIFIED),
            proto: L4Proto::Tcp,
            sport: TELEMETRY_PORT,
        });
        self.arp(crate::denylist::site().telemetry.unwrap_or(Ipv4Addr::UNSPECIFIED));
    }

    fn sensor_telemetry(&mut self, collector: Ipv4Addr, port: u16) {
        self.set.classes.insert(AllowanceClass::AgentTelemetry);
        self.set.elements.insert(Element::InitOut4 { daddr: collector, proto: L4Proto::Tcp, dport: port });
        self.set.elements.insert(Element::ReplyIn4 { saddr: collector, proto: L4Proto::Tcp, sport: port });
        self.arp(collector);
    }

    fn dhcp(&mut self) {
        self.set.classes.insert(AllowanceClass::Dhcp);
        self.set
            .elements
            .insert(Element::Dhcp { gateway: crate::denylist::site().dhcp_gateway.unwrap_or(Ipv4Addr::UNSPECIFIED) });
        self.arp(crate::denylist::site().dhcp_gateway.unwrap_or(Ipv4Addr::UNSPECIFIED));
    }

    fn service(&mut self, client: Ipv4Addr, proto: L4Proto, port: u16) -> Result<(), Rejected> {
        // Listed LAN clients only; never a protected asset, never a gateway, never an address
        // no machine can have, never a management port or DNS. (The registry checked this too.)
        if self.denylist.is_protected_ip(client) || is_gateway_address(client) || !is_host_address(client) {
            return Err(Rejected::new("allowance_protected_peer"));
        }
        if PROTECTED_MGMT_PORTS.contains(&port) || [0, DNS_PORT].contains(&port) || Some(port) == self.sensor_port {
            return Err(Rejected::new("allowance_protected_port"));
        }
        self.set.classes.insert(AllowanceClass::ServiceClient);
        self.set.elements.insert(Element::InitIn4 { saddr: client, proto, dport: port });
        self.set.elements.insert(Element::ReplyOut4 { daddr: client, proto, sport: port });
        self.arp(client);
        Ok(())
    }
}

/// Resolve the compiled allowance set for `target` at `level`.
/// Codes: `level_not_containment`, `target_address_missing`,
/// `forensic_source_unavailable`, `allowance_protected_peer`,
/// `allowance_protected_port`, `amend_q2_only`, `amend_class_not_allowed`,
/// `amend_ttl`, `amend_destination_unavailable`, `sensor_telemetry_port_invalid`.
pub fn resolve(
    target: &RegistryTarget,
    level: QuarantineLevel,
    amendments: &[Amendment],
    denylist: &Denylist,
) -> Result<AllowanceSet, Rejected> {
    if level == QuarantineLevel::Q0 {
        return Err(Rejected::new("level_not_containment"));
    }
    let empty = AllowanceSet { level, classes: BTreeSet::new(), elements: BTreeSet::new() };
    if !amendments.is_empty() && level != QuarantineLevel::Q2 {
        return Err(Rejected::new("amend_q2_only"));
    }
    if level == QuarantineLevel::Q3 {
        return Ok(empty);
    }
    let target_ip = target
        .dhcp_reservation
        .or_else(|| target.ipv4.first().copied())
        .ok_or(Rejected::new("target_address_missing"))?;
    let site = crate::denylist::site();
    let (Some(collector), Some(_)) = (site.telemetry, site.dhcp_gateway) else {
        return Err(Rejected::new("response_site_unconfigured"));
    };
    let sensor_port = site.sensor_port()?;
    let mut b = Builder { target_ip, denylist, sensor_port, set: empty };
    b.forensic(forensic_source(target.allowances.forensic_src_choice)?);
    if target.allowances.telemetry {
        b.telemetry();
        if let Some(port) = sensor_port {
            b.sensor_telemetry(collector, port);
        }
    }
    if target.allowances.dhcp && target.dhcp {
        b.dhcp();
    }
    if level == QuarantineLevel::Q1 {
        for flow in &target.allowances.q1_service_in {
            b.service(flow.client_ip, flow.proto, flow.port)?;
        }
    }
    for a in amendments {
        if a.class != AllowanceClass::AptCache {
            return Err(Rejected::new("amend_class_not_allowed"));
        }
        if a.ttl_s == 0 || a.ttl_s > MAX_AMEND_TTL_S {
            return Err(Rejected::new("amend_ttl"));
        }
        let cache = APT_CACHE.ok_or(Rejected::new("amend_destination_unavailable"))?;
        b.set.classes.insert(AllowanceClass::AptCache);
        b.set.elements.insert(Element::InitOut4 { daddr: cache, proto: L4Proto::Tcp, dport: APT_CACHE_PORT });
        b.set.elements.insert(Element::ReplyIn4 { saddr: cache, proto: L4Proto::Tcp, sport: APT_CACHE_PORT });
        b.arp(cache);
    }
    let set = b.set;
    check_compiled(&set)?;
    Ok(set)
}

/// Re-check a set against the compiled classes (what the guardian lint does
/// for every element): no IPv6 (by type), never 1515, never internet, only the
/// compiled destinations for initiated egress.
pub fn check_compiled(set: &AllowanceSet) -> Result<(), Rejected> {
    let site = crate::denylist::site();
    let sensor_port = site.sensor_port()?;
    let internal = |a| is_internal(&site, a);
    for e in &set.elements {
        let ok = match *e {
            Element::InitOut4 { daddr: peer, proto, dport: port }
            | Element::ReplyIn4 { saddr: peer, proto, sport: port } => {
                proto == L4Proto::Tcp
                    && ((peer == site.telemetry.unwrap_or(Ipv4Addr::UNSPECIFIED) && port == TELEMETRY_PORT)
                        || (site.telemetry == Some(peer) && sensor_port == Some(port))
                        || (APT_CACHE == Some(peer) && port == APT_CACHE_PORT))
            }
            // SSH is the forensic source's alone.
            Element::InitIn4 { saddr: peer, proto, dport: SSH_PORT }
            | Element::ReplyOut4 { daddr: peer, proto, sport: SSH_PORT } => {
                let forensic = [site.forensic_workstation, site.forensic_jump].contains(&Some(peer));
                internal(peer) && forensic && proto == L4Proto::Tcp
            }
            // Never DNS or a management port, nor a telemetry port: the guest must not be able to
            // pose as a collector.
            Element::InitIn4 { saddr: peer, dport: port, .. } | Element::ReplyOut4 { daddr: peer, sport: port, .. } => {
                internal(peer)
                    && ![0, DNS_PORT].contains(&port)
                    && !PROTECTED_MGMT_PORTS.contains(&port)
                    && sensor_port != Some(port)
            }
            Element::ArpOut(a) | Element::ArpIn(a) => internal(a),
            Element::Dhcp { gateway } => gateway == site.dhcp_gateway.unwrap_or(Ipv4Addr::UNSPECIFIED),
        };
        if !ok {
            return Err(Rejected::new("allowance_not_compiled"));
        }
    }
    if set.level == QuarantineLevel::Q3 && !set.elements.is_empty() {
        return Err(Rejected::new("allowance_not_compiled"));
    }
    Ok(())
}

fn is_internal(site: &ResponseSite, a: Ipv4Addr) -> bool {
    site.internal_networks.iter().filter_map(|s| s.parse::<ipnet::Ipv4Net>().ok()).any(|n| n.contains(&a))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::tests::canary;

    #[test]
    fn q3_is_sever_and_q0_is_refused() {
        crate::denylist::enable_test_site();
        let d = Denylist::compiled();
        let t = canary();
        assert!(resolve(&t, QuarantineLevel::Q3, &[], &d).unwrap().is_sever());
        assert_eq!(resolve(&t, QuarantineLevel::Q0, &[], &d).unwrap_err().code(), "level_not_containment");
    }

    #[test]
    fn q2_has_forensic_telemetry_dhcp_and_no_service_clients_or_dns() {
        crate::denylist::enable_test_site();
        let d = Denylist::compiled();
        let s = resolve(&canary(), QuarantineLevel::Q2, &[], &d).unwrap();
        assert!(s.elements.contains(&Element::InitIn4 {
            saddr: crate::denylist::site().forensic_workstation.unwrap_or(Ipv4Addr::UNSPECIFIED),
            proto: L4Proto::Tcp,
            dport: 22
        }));
        assert!(s.elements.contains(&Element::ReplyOut4 {
            daddr: crate::denylist::site().forensic_workstation.unwrap_or(Ipv4Addr::UNSPECIFIED),
            proto: L4Proto::Tcp,
            sport: 22
        }));
        assert!(s.elements.contains(&Element::InitOut4 {
            daddr: crate::denylist::site().telemetry.unwrap_or(Ipv4Addr::UNSPECIFIED),
            proto: L4Proto::Tcp,
            dport: 1514
        }));
        assert!(s.elements.contains(&Element::Dhcp {
            gateway: crate::denylist::site().dhcp_gateway.unwrap_or(Ipv4Addr::UNSPECIFIED)
        }));
        assert!(!s.classes.contains(&AllowanceClass::ServiceClient));
        // Off-subnet forensic source goes through the gateway; asset7.example.test is on-link.
        assert!(
            s.elements
                .contains(&Element::ArpOut(crate::denylist::site().dhcp_gateway.unwrap_or(Ipv4Addr::UNSPECIFIED)))
        );
        assert!(
            s.elements.contains(&Element::ArpOut(crate::denylist::site().telemetry.unwrap_or(Ipv4Addr::UNSPECIFIED)))
        );
        // No DNS anywhere (Q&R §4.4).
        assert!(!s.elements.iter().any(|e| matches!(e, Element::InitOut4 { dport: 53, .. })));
        check_compiled(&s).unwrap();
    }

    #[test]
    fn q1_adds_listed_service_clients_only() {
        crate::denylist::enable_test_site();
        let d = Denylist::compiled();
        let s = resolve(&canary(), QuarantineLevel::Q1, &[], &d).unwrap();
        assert!(s.elements.contains(&Element::InitIn4 {
            saddr: Ipv4Addr::new(192, 0, 2, 76),
            proto: L4Proto::Tcp,
            dport: 443
        }));
        let mut t = canary();
        t.allowances.q1_service_in[0].client_ip = Ipv4Addr::new(192, 0, 2, 89);
        assert_eq!(resolve(&t, QuarantineLevel::Q1, &[], &d).unwrap_err().code(), "allowance_protected_peer");
        let mut t = canary();
        t.allowances.q1_service_in[0].port = 8006;
        assert_eq!(resolve(&t, QuarantineLevel::Q1, &[], &d).unwrap_err().code(), "allowance_protected_port");
    }

    #[test]
    fn a_service_client_gets_no_dns_and_is_an_address_one_machine_can_have() {
        crate::denylist::enable_test_site();
        let d = Denylist::compiled();
        let with = |ip: [u8; 4], port: u16| {
            let mut t = canary();
            t.allowances.q1_service_in[0].client_ip = ip.into();
            t.allowances.q1_service_in[0].port = port;
            resolve(&t, QuarantineLevel::Q1, &[], &d).map(drop).map_err(|e| e.code())
        };
        for port in [0, DNS_PORT].into_iter().chain(PROTECTED_MGMT_PORTS) {
            assert_eq!(with([198, 51, 100, 20], port), Err("allowance_protected_port"), "{port}");
        }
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
            assert_eq!(with(ip, 443), Err("allowance_protected_peer"), "{ip:?}");
        }
        assert_eq!(with([198, 51, 100, 254], 443), Ok(()));
    }

    /// However such an element came to be in a set.
    #[test]
    fn dns_and_management_ports_towards_the_guest_are_not_compiled() {
        crate::denylist::enable_test_site();
        let clean = resolve(&canary(), QuarantineLevel::Q1, &[], &Denylist::compiled()).unwrap();
        let workstation = crate::denylist::site().forensic_workstation.unwrap();
        let with = |e: Element| {
            let mut s = clean.clone();
            s.elements.insert(e);
            check_compiled(&s).map_err(|e| e.code())
        };
        for peer in [Ipv4Addr::new(192, 0, 2, 76), Ipv4Addr::new(198, 51, 100, 20), workstation] {
            for proto in [L4Proto::Tcp, L4Proto::Udp] {
                let pair = |port| {
                    [
                        Element::InitIn4 { saddr: peer, proto, dport: port },
                        Element::ReplyOut4 { daddr: peer, proto, sport: port },
                    ]
                };
                for port in [0, DNS_PORT].into_iter().chain(PROTECTED_MGMT_PORTS) {
                    let ssh = port == SSH_PORT && peer == workstation && proto == L4Proto::Tcp;
                    let want = if ssh { Ok(()) } else { Err("allowance_not_compiled") };
                    for e in pair(port) {
                        assert_eq!(with(e), want, "{e:?}");
                    }
                }
                for e in pair(443) {
                    assert_eq!(with(e), Ok(()), "{e:?}");
                }
            }
        }
    }

    #[test]
    fn registry_flags_narrow_the_set() {
        crate::denylist::enable_test_site();
        let d = Denylist::compiled();
        let mut t = canary();
        t.allowances.telemetry = false;
        t.allowances.dhcp = false;
        let s = resolve(&t, QuarantineLevel::Q2, &[], &d).unwrap();
        assert_eq!(s.classes.iter().copied().collect::<Vec<_>>(), vec![AllowanceClass::ForensicSrc]);
        let mut t = canary();
        t.allowances.forensic_src_choice = ForensicSource::ForensicJump;
        assert_eq!(resolve(&t, QuarantineLevel::Q2, &[], &d).unwrap_err().code(), "forensic_source_unavailable");
    }

    #[test]
    fn amendments_are_q2_only_bounded_and_unavailable_until_the_cache_exists() {
        crate::denylist::enable_test_site();
        let d = Denylist::compiled();
        let t = canary();
        let apt = Amendment { class: AllowanceClass::AptCache, ttl_s: 1800 };
        assert_eq!(resolve(&t, QuarantineLevel::Q1, &[apt], &d).unwrap_err().code(), "amend_q2_only");
        assert_eq!(
            resolve(&t, QuarantineLevel::Q2, &[Amendment { class: AllowanceClass::Telemetry, ttl_s: 60 }], &d)
                .unwrap_err()
                .code(),
            "amend_class_not_allowed"
        );
        assert_eq!(
            resolve(&t, QuarantineLevel::Q2, &[Amendment { class: AllowanceClass::AptCache, ttl_s: 1801 }], &d)
                .unwrap_err()
                .code(),
            "amend_ttl"
        );
        assert_eq!(resolve(&t, QuarantineLevel::Q2, &[apt], &d).unwrap_err().code(), "amend_destination_unavailable");
    }

    #[test]
    fn compiled_check_refuses_widening() {
        crate::denylist::enable_test_site();
        let d = Denylist::compiled();
        let mut s = resolve(&canary(), QuarantineLevel::Q2, &[], &d).unwrap();
        let digest = s.digest();
        s.elements.insert(Element::InitOut4 { daddr: Ipv4Addr::new(1, 1, 1, 1), proto: L4Proto::Tcp, dport: 443 });
        assert_eq!(check_compiled(&s).unwrap_err().code(), "allowance_not_compiled");
        assert_ne!(s.digest(), digest);
        let mut s = resolve(&canary(), QuarantineLevel::Q2, &[], &d).unwrap();
        s.elements.insert(Element::InitIn4 {
            saddr: crate::denylist::site().forensic_workstation.unwrap_or(Ipv4Addr::UNSPECIFIED),
            proto: L4Proto::Tcp,
            dport: 1515,
        });
        assert!(check_compiled(&s).is_err());
    }

    /// The fixture's collector.
    fn collector() -> Ipv4Addr {
        crate::denylist::site().telemetry.unwrap()
    }
    fn sensor_pair(peer: Ipv4Addr, proto: L4Proto, port: u16) -> [Element; 2] {
        [Element::InitOut4 { daddr: peer, proto, dport: port }, Element::ReplyIn4 { saddr: peer, proto, sport: port }]
    }

    /// The digests a site without a sensor port always had: they are in signed manifests and
    /// saved plans.
    #[test]
    fn without_a_sensor_port_the_digests_are_what_they_were() {
        crate::denylist::enable_test_site();
        let d = Denylist::compiled();
        for (level, digest) in [
            (QuarantineLevel::Q1, "e1575c2965d2f07781be48f01c5ec5a890279254c27681764f12ef93a1281281"),
            (QuarantineLevel::Q2, "34be5a2ee3fccd4a682f8666115e44c227b4f898055b680de3c3df08d2b17087"),
            (QuarantineLevel::Q3, "56b01e8f59dc5128e86c86012c143e65307062fd94cb32c24b041092916de625"),
        ] {
            let s = resolve(&canary(), level, &[], &d).unwrap();
            assert_eq!(s.digest().as_str(), digest, "{level:?}");
            assert!(!s.classes.contains(&AllowanceClass::AgentTelemetry));
        }
    }

    #[test]
    fn a_named_sensor_port_is_kept_open_at_q1_and_q2_and_adds_nothing_else() {
        let d = Denylist::compiled();
        for level in [QuarantineLevel::Q1, QuarantineLevel::Q2] {
            let without = resolve(&canary(), level, &[], &d).unwrap();
            let _port = crate::denylist::test_sensor_port(8514);
            let with = resolve(&canary(), level, &[], &d).unwrap();
            assert!(with.classes.contains(&AllowanceClass::AgentTelemetry));
            assert!(with.classes.contains(&AllowanceClass::Telemetry));
            let added: BTreeSet<_> = with.elements.difference(&without.elements).copied().collect();
            assert_eq!(added, BTreeSet::from(sensor_pair(collector(), L4Proto::Tcp, 8514)), "{level:?}");
            assert!(without.elements.is_subset(&with.elements));
            assert!(with.elements.contains(&Element::ArpOut(collector())));
            assert_ne!(with.digest(), without.digest());
            check_compiled(&with).unwrap();
        }
    }

    #[test]
    fn the_sensor_port_is_shut_at_q3_and_where_the_registry_allows_no_telemetry() {
        let _port = crate::denylist::test_sensor_port(8514);
        let d = Denylist::compiled();
        assert!(resolve(&canary(), QuarantineLevel::Q3, &[], &d).unwrap().is_sever());
        let mut severed =
            AllowanceSet { level: QuarantineLevel::Q3, classes: BTreeSet::new(), elements: BTreeSet::new() };
        severed.elements.extend(sensor_pair(collector(), L4Proto::Tcp, 8514));
        assert_eq!(check_compiled(&severed).unwrap_err().code(), "allowance_not_compiled");
        let mut t = canary();
        t.allowances.telemetry = false;
        for level in [QuarantineLevel::Q1, QuarantineLevel::Q2] {
            let s = resolve(&t, level, &[], &d).unwrap();
            assert!(!s.classes.contains(&AllowanceClass::AgentTelemetry));
            assert!(!s.elements.iter().any(|e| matches!(e, Element::InitOut4 { .. } | Element::ReplyIn4 { .. })));
        }
    }

    #[test]
    fn a_forbidden_sensor_port_refuses_the_whole_set() {
        let d = Denylist::compiled();
        let good = resolve(&canary(), QuarantineLevel::Q2, &[], &d).unwrap();
        for port in [0, DNS_PORT, TELEMETRY_PORT, ENROLMENT_PORT].into_iter().chain(PROTECTED_MGMT_PORTS) {
            let _port = crate::denylist::test_sensor_port(port);
            for level in [QuarantineLevel::Q1, QuarantineLevel::Q2] {
                let e = resolve(&canary(), level, &[], &d).unwrap_err();
                assert_eq!(e.code(), "sensor_telemetry_port_invalid", "{port}");
            }
            assert_eq!(check_compiled(&good).unwrap_err().code(), "sensor_telemetry_port_invalid", "{port}");
        }
        // The guard put the site back.
        check_compiled(&good).unwrap();
    }

    #[test]
    fn a_spoofed_sensor_path_is_not_compiled() {
        let d = Denylist::compiled();
        let clean = resolve(&canary(), QuarantineLevel::Q2, &[], &d).unwrap();
        let refused = |e: Element| {
            let mut s = clean.clone();
            s.elements.insert(e);
            assert_eq!(check_compiled(&s).unwrap_err().code(), "allowance_not_compiled", "{e:?}");
        };
        // Not configured: the collector's port is as closed as any other.
        sensor_pair(collector(), L4Proto::Tcp, 8514).into_iter().for_each(refused);
        let _port = crate::denylist::test_sensor_port(8514);
        for e in sensor_pair(collector(), L4Proto::Tcp, 8514) {
            let mut s = clean.clone();
            s.elements.insert(e);
            check_compiled(&s).unwrap();
        }
        // Another machine, another port beside it, another protocol.
        for peer in [Ipv4Addr::new(192, 0, 2, 90), Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::UNSPECIFIED] {
            sensor_pair(peer, L4Proto::Tcp, 8514).into_iter().for_each(refused);
        }
        for port in [8513, 8515, 1515, 22, 443] {
            sensor_pair(collector(), L4Proto::Tcp, port).into_iter().for_each(refused);
        }
        sensor_pair(collector(), L4Proto::Udp, 8514).into_iter().for_each(refused);
        // Nor into the guest, as if it were the collector.
        for proto in [L4Proto::Tcp, L4Proto::Udp] {
            let peer = Ipv4Addr::new(192, 0, 2, 76);
            refused(Element::InitIn4 { saddr: peer, proto, dport: 8514 });
            refused(Element::ReplyOut4 { daddr: peer, proto, sport: 8514 });
        }
        let mut t = canary();
        t.allowances.q1_service_in[0].port = 8514;
        assert_eq!(resolve(&t, QuarantineLevel::Q1, &[], &d).unwrap_err().code(), "allowance_protected_port");
        t.allowances.q1_service_in[0].port = 8515;
        resolve(&t, QuarantineLevel::Q1, &[], &d).unwrap();
    }

    #[test]
    fn digest_is_deterministic() {
        crate::denylist::enable_test_site();
        let d = Denylist::compiled();
        let a = resolve(&canary(), QuarantineLevel::Q2, &[], &d).unwrap();
        let b = resolve(&canary(), QuarantineLevel::Q2, &[], &d).unwrap();
        assert_eq!(a.digest(), b.digest());
        let c = resolve(&canary(), QuarantineLevel::Q1, &[], &d).unwrap();
        assert_ne!(a.digest(), c.digest());
    }
}
