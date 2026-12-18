//! Passive L2 anomaly detector for gateway/LAN visibility:
//!
//! * **ARP spoofing / MAC flip** (`0x0806`): detects Ethernet/ARP sender-MAC mismatches and
//!   unexpected IPv4-to-MAC ownership changes within a bounded table (flagging configured
//!   gateway IPs explicitly).
//! * **Rogue DHCPv4 server** (`UDP 67 -> 68`, `BOOTREPLY`): detects DHCP `OFFER` (2) and
//!   `ACK` (5) messages sent by a server not listed in `authorized_dhcp_servers`.
//! * **Rogue IPv6 Router Advertisement** (`ICMPv6` type `134`): detects Router Advertisements
//!   sent by a link-local router not listed in `authorized_ipv6_routers`.
//!
//! All state is strictly bounded (fixed table caps and cooldowns) and **zero packet payloads,
//! hostnames, or DHCP client options beyond message type / server identifier are retained**.

use crate::util::{be16, be32, byte_at, window};
use spud_proto::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Maximum tracked IPv4 -> MAC bindings in the passive ARP table.
pub const MAX_ARP_ENTRIES: usize = 512;
/// Maximum tracked cooldown keys.
pub const MAX_COOLDOWNS: usize = 256;
/// Default ARP binding time-to-live (seconds).
pub const DEFAULT_ARP_TTL_SECS: u64 = 3_600;
/// Default per-(kind, key) alert cooldown (seconds).
pub const DEFAULT_COOLDOWN_SECS: u64 = 300;

const ETH_HEADER_LEN: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const ETHERTYPE_VLAN_8021Q: u16 = 0x8100;
const ETHERTYPE_VLAN_8021AD: u16 = 0x88a8;
const ETHERTYPE_VLAN_QINQ: u16 = 0x9100;

const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;
const ICMPV6_ROUTER_ADVERTISEMENT: u8 = 134;
const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

/// An authorized DHCPv4 server (`mac` optional; when `Some`, both MAC and IP must match).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorizedDhcpServer {
    pub ip: Ipv4Addr,
    pub mac: Option<[u8; 6]>,
}

/// An authorized IPv6 Router Advertisement sender (`mac` optional; when `Some`, both must match).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorizedIpv6Router {
    pub ip: Ipv6Addr,
    pub mac: Option<[u8; 6]>,
}

/// Configuration for [`L2AnomalyDetector`].
#[derive(Clone, Debug)]
pub struct L2Config {
    /// Gateway IPv4 addresses whose MAC flips carry `is_gateway = true`.
    pub gateway_ips: BTreeSet<Ipv4Addr>,
    /// Authorized DHCPv4 servers. When empty, rogue-DHCP detection is disabled (avoiding false positives).
    pub authorized_dhcp_servers: Vec<AuthorizedDhcpServer>,
    /// Authorized IPv6 routers. When empty, rogue-RA detection is disabled.
    pub authorized_ipv6_routers: Vec<AuthorizedIpv6Router>,
    /// ARP entry TTL in seconds (default 3600).
    pub arp_ttl_secs: u64,
    /// Per-alert cooldown in seconds (default 300).
    pub cooldown_secs: u64,
}

impl Default for L2Config {
    fn default() -> Self {
        Self {
            gateway_ips: BTreeSet::new(),
            authorized_dhcp_servers: Vec::new(),
            authorized_ipv6_routers: Vec::new(),
            arp_ttl_secs: DEFAULT_ARP_TTL_SECS,
            cooldown_secs: DEFAULT_COOLDOWN_SECS,
        }
    }
}

/// Closed L2 anomaly alert types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum L2AlertKind {
    ArpSpoof,
    RogueDhcp,
    RogueIpv6Ra,
}

impl L2AlertKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            L2AlertKind::ArpSpoof => "l2_arp_spoof",
            L2AlertKind::RogueDhcp => "l2_rogue_dhcp",
            L2AlertKind::RogueIpv6Ra => "l2_rogue_ra",
        }
    }
}

/// One privacy-typed L2 anomaly alert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L2Alert {
    pub kind: L2AlertKind,
    pub reason: &'static str,
    pub ts_secs: u64,
    /// Outer (or single) 802.1Q/802.1ad VLAN identifier, when tagged (`None` when untagged).
    pub vlan_id: Option<u16>,
    /// Inner 802.1Q VLAN identifier for QinQ double-tagged frames, when present.
    pub inner_vlan_id: Option<u16>,
    pub src_mac: [u8; 6],
    pub prev_mac: Option<[u8; 6]>,
    pub ip: IpAddr,
    pub is_gateway: bool,
    pub detail: Option<&'static str>,
}

impl L2Alert {
    /// Serialize into a closed canonical [`Value`] with no raw frame bytes.
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("kind".into(), Value::from(self.kind.as_str()));
        m.insert("reason".into(), Value::from(self.reason));
        m.insert("ts".into(), Value::from(self.ts_secs));
        if let Some(vlan) = self.vlan_id {
            m.insert("vlan_id".into(), Value::from(u64::from(vlan)));
        }
        if let Some(inner) = self.inner_vlan_id {
            m.insert("inner_vlan_id".into(), Value::from(u64::from(inner)));
        }
        m.insert("src_mac".into(), Value::from(format_mac(self.src_mac)));
        if let Some(prev) = self.prev_mac {
            m.insert("prev_mac".into(), Value::from(format_mac(prev)));
        }
        m.insert("ip".into(), Value::from(self.ip.to_string()));
        m.insert("is_gateway".into(), Value::from(self.is_gateway));
        if let Some(detail) = self.detail {
            m.insert("detail".into(), Value::from(detail));
        }
        Value::Object(m)
    }
}

fn vlan_scope_label(outer: Option<u16>, inner: Option<u16>) -> String {
    match (outer, inner) {
        (None, None) => "u".to_owned(),
        (Some(o), None) => format!("t{o}"),
        (Some(o), Some(i)) => format!("q{o}.{i}"),
        (None, Some(i)) => format!("i{i}"),
    }
}

/// Format a 6-byte MAC address as lowercase colon-separated hex.
pub fn format_mac(mac: [u8; 6]) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

type ArpBindingKey = (Option<u16>, Option<u16>, Ipv4Addr);

/// Bounded passive L2 anomaly detector.
#[derive(Debug)]
pub struct L2AnomalyDetector {
    cfg: L2Config,
    /// `(outer_vlan, inner_vlan, ipv4) -> (mac, last_seen_secs)`
    arp_table: BTreeMap<ArpBindingKey, ([u8; 6], u64)>,
    /// `(kind, key) -> last_alert_secs`
    cooldowns: BTreeMap<(L2AlertKind, String), u64>,
    pub arp_evictions: u64,
}

impl L2AnomalyDetector {
    pub fn new(cfg: L2Config) -> Self {
        Self { cfg, arp_table: BTreeMap::new(), cooldowns: BTreeMap::new(), arp_evictions: 0 }
    }

    /// Number of tracked `(vlan, ipv4)` ARP bindings.
    pub fn arp_len(&self) -> usize {
        self.arp_table.len()
    }

    /// Inspect one raw Ethernet frame (with up to two 802.1Q/802.1ad VLAN tags).
    /// Returns `Some(L2Alert)` when a bounded anomaly triggers outside cooldown.
    pub fn observe_ethernet(&mut self, frame: &[u8], now_secs: u64) -> Option<L2Alert> {
        let src_mac_slice = window(frame, 6, 6)?;
        let src_mac: [u8; 6] = src_mac_slice.try_into().ok()?;
        let mut ethertype = be16(frame, 12)?;
        let mut offset = ETH_HEADER_LEN;
        let mut outer_vlan: Option<u16> = None;
        let mut inner_vlan: Option<u16> = None;

        for _ in 0..2 {
            if matches!(ethertype, ETHERTYPE_VLAN_8021Q | ETHERTYPE_VLAN_8021AD | ETHERTYPE_VLAN_QINQ) {
                let tci = be16(frame, offset)?;
                let vid = tci & 0x0fff;
                if outer_vlan.is_none() {
                    outer_vlan = Some(vid);
                } else {
                    inner_vlan = Some(vid);
                }
                ethertype = be16(frame, offset.checked_add(2)?)?;
                offset = offset.checked_add(4)?;
            } else {
                break;
            }
        }

        let payload = frame.get(offset..)?;
        match ethertype {
            ETHERTYPE_ARP => self.inspect_arp(src_mac, outer_vlan, inner_vlan, payload, now_secs),
            ETHERTYPE_IPV4 if !self.cfg.authorized_dhcp_servers.is_empty() => {
                self.inspect_dhcpv4(src_mac, outer_vlan, inner_vlan, payload, now_secs)
            }
            ETHERTYPE_IPV6 if !self.cfg.authorized_ipv6_routers.is_empty() => {
                self.inspect_ipv6_ra(src_mac, outer_vlan, inner_vlan, payload, now_secs)
            }
            _ => None,
        }
    }

    fn allow_alert(&mut self, kind: L2AlertKind, key: String, now_secs: u64) -> bool {
        if let Some(&last) = self.cooldowns.get(&(kind, key.clone()))
            && now_secs.saturating_sub(last) < self.cfg.cooldown_secs
        {
            return false;
        }
        if self.cooldowns.len() >= MAX_COOLDOWNS {
            let cd = self.cfg.cooldown_secs;
            self.cooldowns.retain(|_, t| now_secs.saturating_sub(*t) < cd);
            if self.cooldowns.len() >= MAX_COOLDOWNS
                && let Some(first) = self.cooldowns.keys().next().cloned()
            {
                self.cooldowns.remove(&first);
            }
        }
        self.cooldowns.insert((kind, key), now_secs);
        true
    }

    fn inspect_arp(
        &mut self,
        eth_src_mac: [u8; 6],
        vlan_id: Option<u16>,
        inner_vlan_id: Option<u16>,
        payload: &[u8],
        now_secs: u64,
    ) -> Option<L2Alert> {
        // RFC 826 Ethernet + IPv4 ARP is 28 bytes.
        if payload.len() < 28 {
            return None;
        }
        let htype = be16(payload, 0)?;
        let ptype = be16(payload, 2)?;
        let hlen = byte_at(payload, 4)?;
        let plen = byte_at(payload, 5)?;
        let opcode = be16(payload, 6)?;
        if htype != 1 || ptype != ETHERTYPE_IPV4 || hlen != 6 || plen != 4 || !matches!(opcode, 1 | 2) {
            return None;
        }
        let sha: [u8; 6] = window(payload, 8, 6)?.try_into().ok()?;
        let spa = Ipv4Addr::from(be32(payload, 14)?);
        let tpa = Ipv4Addr::from(be32(payload, 24)?);

        // Ignore all-zero ARP probe sender IPs (RFC 5227) and all-zero / multicast sender MACs.
        if spa.is_unspecified() || sha == [0; 6] || sha.first().is_some_and(|b| (b & 1) != 0) {
            return None;
        }

        let is_gateway = self.cfg.gateway_ips.contains(&spa);
        let vlan_tag = vlan_scope_label(vlan_id, inner_vlan_id);

        // 1. Ethernet source MAC disagrees with ARP sender hardware address.
        if eth_src_mac != sha {
            let key = format!("mismatch:{vlan_tag}:{spa}");
            if self.allow_alert(L2AlertKind::ArpSpoof, key, now_secs) {
                return Some(L2Alert {
                    kind: L2AlertKind::ArpSpoof,
                    reason: "ethernet_sender_mac_mismatch",
                    ts_secs: now_secs,
                    vlan_id,
                    inner_vlan_id,
                    src_mac: sha,
                    prev_mac: Some(eth_src_mac),
                    ip: IpAddr::V4(spa),
                    is_gateway,
                    detail: Some(if opcode == 2 { "arp_reply" } else { "arp_request" }),
                });
            }
            return None;
        }

        // Only trust replies and gratuitous requests (spa == tpa) for IP -> MAC ownership tracking.
        if opcode == 1 && spa != tpa {
            return None;
        }

        let table_key = (vlan_id, inner_vlan_id, spa);
        if let Some(&(prev_mac, last_seen)) = self.arp_table.get(&table_key) {
            let fresh = now_secs.saturating_sub(last_seen) <= self.cfg.arp_ttl_secs;
            self.arp_table.insert(table_key, (sha, now_secs));
            if fresh && prev_mac != sha {
                let cd_key = format!("flip:{vlan_tag}:{spa}:{}", format_mac(sha));
                if self.allow_alert(L2AlertKind::ArpSpoof, cd_key, now_secs) {
                    return Some(L2Alert {
                        kind: L2AlertKind::ArpSpoof,
                        reason: "ip_mac_flip",
                        ts_secs: now_secs,
                        vlan_id,
                        inner_vlan_id,
                        src_mac: sha,
                        prev_mac: Some(prev_mac),
                        ip: IpAddr::V4(spa),
                        is_gateway,
                        detail: Some(if opcode == 2 { "arp_reply" } else { "gratuitous_arp" }),
                    });
                }
            }
            return None;
        }

        if self.arp_table.len() >= MAX_ARP_ENTRIES {
            let ttl = self.cfg.arp_ttl_secs;
            self.arp_table.retain(|_, (_, seen)| now_secs.saturating_sub(*seen) <= ttl);
            if self.arp_table.len() >= MAX_ARP_ENTRIES
                && let Some(oldest_key) = self.arp_table.iter().min_by_key(|(_, (_, seen))| *seen).map(|(k, _)| *k)
            {
                self.arp_table.remove(&oldest_key);
                self.arp_evictions = self.arp_evictions.saturating_add(1);
            }
        }
        self.arp_table.insert(table_key, (sha, now_secs));
        None
    }

    fn inspect_dhcpv4(
        &mut self,
        eth_src_mac: [u8; 6],
        vlan_id: Option<u16>,
        inner_vlan_id: Option<u16>,
        ipv4: &[u8],
        now_secs: u64,
    ) -> Option<L2Alert> {
        let ver_ihl = byte_at(ipv4, 0)?;
        if (ver_ihl >> 4) != 4 {
            return None;
        }
        let ihl = usize::from(ver_ihl & 0x0f).checked_mul(4)?;
        if ihl < 20 || ipv4.len() < ihl.checked_add(8)? {
            return None;
        }
        // Skip non-initial fragments (fragment offset != 0).
        let frag_field = be16(ipv4, 6)?;
        if (frag_field & 0x1fff) != 0 {
            return None;
        }
        if byte_at(ipv4, 9)? != IPPROTO_UDP {
            return None;
        }
        let src_ip = Ipv4Addr::from(be32(ipv4, 12)?);
        let udp = ipv4.get(ihl..)?;
        let src_port = be16(udp, 0)?;
        let dst_port = be16(udp, 2)?;
        let udp_len = usize::from(be16(udp, 4)?);
        if src_port != 67 || dst_port != 68 || udp_len < 8 + 240 || udp.len() < 8 + 240 {
            return None;
        }
        let bootp = udp.get(8..udp_len.min(udp.len()))?;
        // BOOTREPLY = 2
        if byte_at(bootp, 0)? != 2 {
            return None;
        }
        if window(bootp, 236, 4)? != DHCP_MAGIC_COOKIE.as_slice() {
            return None;
        }
        let options = bootp.get(240..)?;
        let mut msg_type: Option<u8> = None;
        let mut server_id: Option<Ipv4Addr> = None;
        let mut pos = 0usize;
        let mut steps = 0usize;
        while pos < options.len() && steps < 64 {
            steps += 1;
            let opt = byte_at(options, pos)?;
            pos += 1;
            if opt == 0 {
                continue;
            }
            if opt == 255 {
                break;
            }
            let len = usize::from(byte_at(options, pos)?);
            pos += 1;
            let data = window(options, pos, len)?;
            pos = pos.checked_add(len)?;
            if opt == 53 && len == 1 {
                msg_type = byte_at(data, 0);
            } else if opt == 54 && len == 4 {
                server_id = Some(Ipv4Addr::from(be32(data, 0)?));
            }
        }
        let detail = match msg_type {
            Some(2) => "dhcp_offer",
            Some(5) => "dhcp_ack",
            _ => return None,
        };
        let advertised_ip = server_id.unwrap_or(src_ip);
        let authorized = self
            .cfg
            .authorized_dhcp_servers
            .iter()
            .any(|s| (s.ip == src_ip || s.ip == advertised_ip) && s.mac.is_none_or(|m| m == eth_src_mac));
        if authorized {
            return None;
        }
        let cd_key =
            format!("dhcp:{}:{advertised_ip}:{}", vlan_scope_label(vlan_id, inner_vlan_id), format_mac(eth_src_mac));
        if !self.allow_alert(L2AlertKind::RogueDhcp, cd_key, now_secs) {
            return None;
        }
        Some(L2Alert {
            kind: L2AlertKind::RogueDhcp,
            reason: "unauthorized_dhcp_server",
            ts_secs: now_secs,
            vlan_id,
            inner_vlan_id,
            src_mac: eth_src_mac,
            prev_mac: None,
            ip: IpAddr::V4(advertised_ip),
            is_gateway: self.cfg.gateway_ips.contains(&advertised_ip),
            detail: Some(detail),
        })
    }

    fn inspect_ipv6_ra(
        &mut self,
        eth_src_mac: [u8; 6],
        vlan_id: Option<u16>,
        inner_vlan_id: Option<u16>,
        ipv6: &[u8],
        now_secs: u64,
    ) -> Option<L2Alert> {
        if ipv6.len() < 40 || (byte_at(ipv6, 0)? >> 4) != 6 {
            return None;
        }
        let mut next_hdr = byte_at(ipv6, 6)?;
        let src_bytes: [u8; 16] = window(ipv6, 8, 16)?.try_into().ok()?;
        let src_ip = Ipv6Addr::from(src_bytes);
        let mut pos = 40usize;

        // Walk up to 4 standard extension headers if present before ICMPv6.
        for _ in 0..4 {
            if next_hdr == IPPROTO_ICMPV6 {
                break;
            }
            if matches!(next_hdr, 0 | 43 | 60) {
                next_hdr = byte_at(ipv6, pos)?;
                let hdr_ext_len = usize::from(byte_at(ipv6, pos.checked_add(1)?)?);
                let step = hdr_ext_len.checked_add(1)?.checked_mul(8)?;
                pos = pos.checked_add(step)?;
            } else {
                return None;
            }
        }
        if next_hdr != IPPROTO_ICMPV6 {
            return None;
        }
        let icmpv6 = ipv6.get(pos..)?;
        // RFC 4861 Router Advertisement is at least 16 bytes, type 134, code 0.
        if icmpv6.len() < 16 || byte_at(icmpv6, 0)? != ICMPV6_ROUTER_ADVERTISEMENT || byte_at(icmpv6, 1)? != 0 {
            return None;
        }
        let authorized =
            self.cfg.authorized_ipv6_routers.iter().any(|r| r.ip == src_ip && r.mac.is_none_or(|m| m == eth_src_mac));
        if authorized {
            return None;
        }
        let cd_key = format!("ra:{}:{src_ip}:{}", vlan_scope_label(vlan_id, inner_vlan_id), format_mac(eth_src_mac));
        if !self.allow_alert(L2AlertKind::RogueIpv6Ra, cd_key, now_secs) {
            return None;
        }
        let router_lifetime = be16(icmpv6, 6).unwrap_or(0);
        Some(L2Alert {
            kind: L2AlertKind::RogueIpv6Ra,
            reason: "unauthorized_ipv6_router_advertisement",
            ts_secs: now_secs,
            vlan_id,
            inner_vlan_id,
            src_mac: eth_src_mac,
            prev_mac: None,
            ip: IpAddr::V6(src_ip),
            is_gateway: false,
            detail: Some(if router_lifetime > 0 { "active_router_lifetime" } else { "zero_router_lifetime" }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arp_frame(
        eth_src: [u8; 6],
        vlan: Option<u16>,
        opcode: u16,
        sha: [u8; 6],
        spa: Ipv4Addr,
        tpa: Ipv4Addr,
    ) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&eth_src);
        if let Some(vid) = vlan {
            f.extend_from_slice(&ETHERTYPE_VLAN_8021Q.to_be_bytes());
            f.extend_from_slice(&vid.to_be_bytes());
        }
        f.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
        f.extend_from_slice(&1u16.to_be_bytes());
        f.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        f.push(6);
        f.push(4);
        f.extend_from_slice(&opcode.to_be_bytes());
        f.extend_from_slice(&sha);
        f.extend_from_slice(&spa.octets());
        f.extend_from_slice(&[0; 6]);
        f.extend_from_slice(&tpa.octets());
        f
    }

    fn dhcp_offer_frame(src_mac: [u8; 6], src_ip: Ipv4Addr, vlan: Option<u16>, msg_type: u8) -> Vec<u8> {
        let mut bootp = vec![0u8; 240];
        bootp[0] = 2; // BOOTREPLY
        bootp[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        // Option 53: DHCP Message Type
        bootp.extend_from_slice(&[53, 1, msg_type]);
        // Option 54: Server Identifier
        bootp.extend_from_slice(&[54, 4]);
        bootp.extend_from_slice(&src_ip.octets());
        bootp.push(255);

        let udp_len = (8 + bootp.len()) as u16;
        let ip_len = (20 + usize::from(udp_len)) as u16;
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&src_mac);
        if let Some(vid) = vlan {
            f.extend_from_slice(&ETHERTYPE_VLAN_8021Q.to_be_bytes());
            f.extend_from_slice(&vid.to_be_bytes());
        }
        f.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&ip_len.to_be_bytes());
        ip[9] = IPPROTO_UDP;
        ip[12..16].copy_from_slice(&src_ip.octets());
        ip[16..20].copy_from_slice(&[255, 255, 255, 255]);
        f.extend_from_slice(&ip);
        f.extend_from_slice(&67u16.to_be_bytes());
        f.extend_from_slice(&68u16.to_be_bytes());
        f.extend_from_slice(&udp_len.to_be_bytes());
        f.extend_from_slice(&0u16.to_be_bytes());
        f.extend_from_slice(&bootp);
        f
    }

    fn ipv6_ra_frame(src_mac: [u8; 6], src_ip: Ipv6Addr, lifetime: u16) -> Vec<u8> {
        let mut icmp = vec![0u8; 16];
        icmp[0] = ICMPV6_ROUTER_ADVERTISEMENT;
        icmp[1] = 0;
        icmp[6..8].copy_from_slice(&lifetime.to_be_bytes());

        let mut f = vec![0x33, 0x33, 0x00, 0x00, 0x00, 0x01];
        f.extend_from_slice(&src_mac);
        f.extend_from_slice(&ETHERTYPE_IPV6.to_be_bytes());
        let mut ip6 = vec![0u8; 40];
        ip6[0] = 0x60;
        ip6[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
        ip6[6] = IPPROTO_ICMPV6;
        ip6[7] = 255;
        ip6[8..24].copy_from_slice(&src_ip.octets());
        ip6[24..40].copy_from_slice(&Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1).octets());
        f.extend_from_slice(&ip6);
        f.extend_from_slice(&icmp);
        f
    }

    #[test]
    fn detects_arp_spoof_rogue_dhcp_and_rogue_ipv6_ra() {
        let gw_ip = Ipv4Addr::new(192, 0, 2, 1);
        let gw_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let attacker_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
        let auth_ra_ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let rogue_ra_ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x66);

        let cfg = L2Config {
            gateway_ips: BTreeSet::from([gw_ip]),
            authorized_dhcp_servers: vec![AuthorizedDhcpServer { ip: gw_ip, mac: Some(gw_mac) }],
            authorized_ipv6_routers: vec![AuthorizedIpv6Router { ip: auth_ra_ip, mac: Some(gw_mac) }],
            ..L2Config::default()
        };
        let mut det = L2AnomalyDetector::new(cfg);

        // 1. Baseline gateway ARP reply -> clean.
        assert!(
            det.observe_ethernet(&arp_frame(gw_mac, Some(20), 2, gw_mac, gw_ip, Ipv4Addr::new(192, 0, 2, 50)), 1_000)
                .is_none()
        );

        // Attacker claims gateway IP on same VLAN -> ARP spoof alert with is_gateway = true!
        let arp_alert = det
            .observe_ethernet(
                &arp_frame(attacker_mac, Some(20), 2, attacker_mac, gw_ip, Ipv4Addr::new(192, 0, 2, 50)),
                1_010,
            )
            .expect("arp flip alert");
        assert_eq!(arp_alert.kind, L2AlertKind::ArpSpoof);
        assert_eq!(arp_alert.reason, "ip_mac_flip");
        assert!(arp_alert.is_gateway);
        assert_eq!(arp_alert.prev_mac, Some(gw_mac));
        assert_eq!(arp_alert.vlan_id, Some(20));
        assert_eq!(arp_alert.to_value().get("kind").and_then(Value::as_str), Some("l2_arp_spoof"));

        // Cooldown suppresses duplicate within 300s.
        assert!(
            det.observe_ethernet(&arp_frame(gw_mac, Some(20), 2, gw_mac, gw_ip, Ipv4Addr::new(192, 0, 2, 50)), 1_015)
                .is_some()
        );
        assert!(
            det.observe_ethernet(
                &arp_frame(attacker_mac, Some(20), 2, attacker_mac, gw_ip, Ipv4Addr::new(192, 0, 2, 50)),
                1_020
            )
            .is_none()
        );

        // 2. Authorized DHCP Offer -> clean; rogue DHCP Offer -> l2_rogue_dhcp!
        assert!(det.observe_ethernet(&dhcp_offer_frame(gw_mac, gw_ip, Some(20), 2), 1_030).is_none());
        let dhcp_alert = det
            .observe_ethernet(&dhcp_offer_frame(attacker_mac, Ipv4Addr::new(192, 0, 2, 200), Some(20), 2), 1_031)
            .expect("rogue dhcp alert");
        assert_eq!(dhcp_alert.kind, L2AlertKind::RogueDhcp);
        assert_eq!(dhcp_alert.detail, Some("dhcp_offer"));

        // 3. Authorized IPv6 RA -> clean; rogue IPv6 RA -> l2_rogue_ra!
        assert!(det.observe_ethernet(&ipv6_ra_frame(gw_mac, auth_ra_ip, 1800), 1_040).is_none());
        let ra_alert =
            det.observe_ethernet(&ipv6_ra_frame(attacker_mac, rogue_ra_ip, 1800), 1_041).expect("rogue ra alert");
        assert_eq!(ra_alert.kind, L2AlertKind::RogueIpv6Ra);
        assert_eq!(ra_alert.detail, Some("active_router_lifetime"));

        // Truncated/junk frames never panic.
        assert!(det.observe_ethernet(&[], 1_050).is_none());
        assert!(det.observe_ethernet(&[0u8; 18], 1_050).is_none());
    }

    #[test]
    fn qinq_inner_vlans_and_untagged_vs_vlan0_stay_distinct() {
        let qinq_arp = |outer: u16, inner: u16, mac: [u8; 6], ip: Ipv4Addr| -> Vec<u8> {
            let mut f = vec![0xff; 6];
            f.extend_from_slice(&mac);
            f.extend_from_slice(&ETHERTYPE_VLAN_8021AD.to_be_bytes());
            f.extend_from_slice(&outer.to_be_bytes());
            f.extend_from_slice(&ETHERTYPE_VLAN_8021Q.to_be_bytes());
            f.extend_from_slice(&inner.to_be_bytes());
            f.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
            f.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
            f.extend_from_slice(&mac);
            f.extend_from_slice(&ip.octets());
            f.extend_from_slice(&[0; 6]);
            f.extend_from_slice(&ip.octets());
            f
        };
        let mut det = L2AnomalyDetector::new(L2Config::default());
        let ip = Ipv4Addr::new(192, 0, 2, 10);
        let m1 = [0x02, 0x00, 0x00, 0x00, 0x01, 0x01];
        let m2 = [0x02, 0x00, 0x00, 0x00, 0x01, 0x02];
        let m3 = [0x02, 0x00, 0x00, 0x00, 0x01, 0x03];

        // Same outer S-TAG (100), same IP, different inner C-TAGs (10 vs 20) -> NOT a MAC flip.
        assert!(det.observe_ethernet(&qinq_arp(100, 10, m1, ip), 1_000).is_none());
        assert!(det.observe_ethernet(&qinq_arp(100, 20, m2, ip), 1_001).is_none());

        // Flip on the exact same (outer=100, inner=10) -> alert carries both vlan_id and inner_vlan_id.
        let alert = det.observe_ethernet(&qinq_arp(100, 10, m3, ip), 1_002).expect("qinq flip");
        assert_eq!(alert.vlan_id, Some(100));
        assert_eq!(alert.inner_vlan_id, Some(10));
        assert_eq!(alert.to_value().get("inner_vlan_id").and_then(Value::as_i64), Some(10));

        // Untagged (None) vs VLAN 0 (Some(0)) with same IP and different MACs stay distinct.
        assert!(det.observe_ethernet(&arp_frame(m1, None, 2, m1, ip, ip), 1_003).is_none());
        assert!(det.observe_ethernet(&arp_frame(m2, Some(0), 2, m2, ip, ip), 1_004).is_none());
    }
}
