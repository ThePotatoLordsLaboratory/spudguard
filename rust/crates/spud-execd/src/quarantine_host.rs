//! Universal network-host quarantine planner (Wave 35C-Core).
//!
//! **Plans only.** Nothing here runs a program, opens a socket or writes a file. Every
//! builder takes a [`QuarantineTarget`], checks it in full ([`QuarantineTarget::validate`])
//! and returns either a refusal code or a fixed, deterministic artifact for a caller to
//! carry out:
//!
//! | Builder | Output | Expiry if every SpudGuard program dies |
//! |---|---|---|
//! | [`build_nft_quarantine_script`] / [`build_nft_release_script`] | an `nft -f -` script | the kernel drops the set element after `lease_secs` |
//! | [`build_pve_quarantine_plan`] / [`build_pve_quarantine_plan_with_nic`] | argv steps (no shell) plus a guest `.fw` file body | none: the guardian must release |
//! | [`build_unifi_spec`], [`build_opnsense_spec`], [`build_pfsense_spec`], [`build_mikrotik_spec`], [`build_openwrt_spec`], [`build_webhook_spec`] | one HTTP request descriptor with a canonical JSON body | MikroTik: the router's own address-list timeout; the rest: none |
//!
//! **What is always refused.** A target address that is loopback, unspecified (or in
//! `0.0.0.0/8`), multicast, the IPv4 broadcast address, link-local, the manager's own address
//! or any address in `protected_ips` (IPv4-mapped IPv6 addresses are compared as IPv4); a MAC
//! that is not canonical lowercase, all-zero, broadcast or any group (multicast) address; a
//! Proxmox VMID below 100, above 999 999 999 or in `protected_vmids`; a lease outside
//! 60..=3600 s; an empty, oversized, zero or duplicated manager port list.
//!
//! **Management escape hatch.** Every ruleset accepts bidirectional TCP traffic between the
//! target and the manager on the listed ports — outbound sensor uplink (`daddr manager tcp
//! dport`), inbound manager repair-door/release (`saddr manager tcp dport`), stateful
//! `established,related` replies, and non-SYN `ACK` replies (`tcp sport { ports } tcp flags &
//! (syn|ack) == ack`) so pre-existing SSH and sensor sessions survive when Linux attaches
//! `nf_conntrack` hooks lazily mid-stream — *before* any drop. Under [`NftPlacement::HostLocal`],
//! RFC 4861 on-link IPv6 Neighbor Discovery (`ip6 hoplimit 255`, `icmpv6 code 0`) is also kept
//! open (`NS`/`NA`/`RA` inbound; kernel-only `NS`/`NA` outbound after dropping any userspace
//! `meta skuid 0-4294967294` packets sourced from `@quarantined_v6`, and never outbound `RA`)
//! so dual-stack or IPv6 hosts survive neighbor unreachability detection (NUD) across a lease
//! without permitting raw-socket ICMPv6 exfiltration.
//!
//! **Zero injection.** Every value placed into a script, argv element, path or body is a typed
//! address, a number or a string that passed a closed character-class check; JSON bodies are
//! written with `spud_proto::canonical` (no string concatenation of JSON).
//!
//! **Qualification.** Builders are unit-tested only. No ruleset, plan or descriptor here has
//! been run against a live firewall, hypervisor or network controller. The pfSense and
//! MikroTik descriptors follow the vendors' public REST documentation; their exact shapes
//! (alias id, `append`/`remove`, entry `.id`) must be confirmed against the device's own API
//! schema before use.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use spud_proto::{Map, Value, canonical};
use std::net::{IpAddr, Ipv4Addr};

// ---------------------------------------------------------------------------------------------
// Limits.
// ---------------------------------------------------------------------------------------------

/// Shortest lease, seconds.
pub const MIN_LEASE_SECS: u32 = 60;
/// Longest lease, seconds.
pub const MAX_LEASE_SECS: u32 = 3600;
/// Most manager ports in the escape hatch.
pub const MAX_MANAGER_PORTS: usize = 8;
/// Most protected addresses one target may carry.
pub const MAX_PROTECTED_IPS: usize = 256;
/// Most protected VMIDs one target may carry.
pub const MAX_PROTECTED_VMIDS: usize = 1024;
/// Lowest Proxmox VMID (Proxmox itself refuses lower).
pub const MIN_VMID: u32 = 100;
/// Highest Proxmox VMID.
pub const MAX_VMID: u32 = 999_999_999;
/// Lowest quarantine VLAN tag (1 is the usual native VLAN and is refused).
pub const MIN_QUARANTINE_VLAN: u16 = 2;
/// Highest quarantine VLAN tag.
pub const MAX_QUARANTINE_VLAN: u16 = 4094;

// ---------------------------------------------------------------------------------------------
// The lease.
// ---------------------------------------------------------------------------------------------

/// One quarantine lease: who is isolated, for how long, and what must stay reachable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantineTarget {
    /// `[a-z0-9][a-z0-9_-]{3,63}`.
    pub lease_id: String,
    /// Canonical lowercase host name (RFC 1123 labels, at most 253 bytes).
    pub host_id: String,
    /// The address to isolate.
    pub target_ip: Option<IpAddr>,
    /// The station MAC to isolate, canonical `aa:bb:cc:dd:ee:ff`.
    pub target_mac: Option<String>,
    /// The Proxmox guest to isolate.
    pub proxmox_vmid: Option<u32>,
    /// The Proxmox node that holds the guest, `[a-z0-9][a-z0-9-]{0,62}`.
    pub proxmox_node: Option<String>,
    /// Lease length, `60..=3600` seconds.
    pub lease_secs: u32,
    /// The SpudGuard manager, kept reachable through the escape hatch.
    pub manager_ip: IpAddr,
    /// Manager TCP ports kept reachable, `1..=8` distinct non-zero ports.
    pub manager_allowed_ports: Vec<u16>,
    /// Addresses never isolated (gateways, DNS, hypervisors, controllers, the manager).
    pub protected_ips: Vec<IpAddr>,
    /// Proxmox guests never isolated.
    pub protected_vmids: Vec<u32>,
    /// Why, as a slug: `[a-z0-9][a-z0-9_-]{2,63}`.
    pub reason_code: String,
}

impl QuarantineTarget {
    /// Check every field. The first failure is returned as a stable refusal code.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !is_token(&self.lease_id, 4, 64, |b| b.is_ascii_lowercase() || b.is_ascii_digit(), |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
        }) {
            return Err("lease_id_invalid");
        }
        if !is_host_name(&self.host_id) {
            return Err("host_id_invalid");
        }
        if !is_token(&self.reason_code, 3, 64, |b| b.is_ascii_lowercase() || b.is_ascii_digit(), |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
        }) {
            return Err("reason_code_invalid");
        }
        if !(MIN_LEASE_SECS..=MAX_LEASE_SECS).contains(&self.lease_secs) {
            return Err("lease_secs_out_of_range");
        }
        if self.protected_ips.len() > MAX_PROTECTED_IPS {
            return Err("protected_ips_too_many");
        }
        if self.protected_vmids.len() > MAX_PROTECTED_VMIDS {
            return Err("protected_vmids_too_many");
        }
        let manager = self.manager_ip.to_canonical();
        check_manager_ip(manager)?;
        check_ports(&self.manager_allowed_ports)?;
        if self.target_ip.is_none() && self.target_mac.is_none() && self.proxmox_vmid.is_none() {
            return Err("target_selector_missing");
        }
        if let Some(ip) = self.target_ip {
            let ip = ip.to_canonical();
            check_target_ip(ip)?;
            if ip == manager {
                return Err("target_ip_is_manager");
            }
            if self.protected_ips.iter().any(|p| p.to_canonical() == ip) {
                return Err("target_ip_protected");
            }
        }
        if let Some(mac) = &self.target_mac {
            check_target_mac(mac)?;
        }
        if let Some(vmid) = self.proxmox_vmid {
            if !(MIN_VMID..=MAX_VMID).contains(&vmid) {
                return Err("proxmox_vmid_out_of_range");
            }
            if self.protected_vmids.contains(&vmid) {
                return Err("proxmox_vmid_protected");
            }
        }
        if let Some(node) = &self.proxmox_node
            && !is_token(node, 1, 63, |b| b.is_ascii_lowercase() || b.is_ascii_digit(), |b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
            })
        {
            return Err("proxmox_node_invalid");
        }
        Ok(())
    }

    /// The target address in canonical form (IPv4-mapped IPv6 shown as IPv4).
    fn canonical_target_ip(&self) -> Option<IpAddr> {
        self.target_ip.map(|ip| ip.to_canonical())
    }

    /// The manager ports, sorted.
    fn sorted_ports(&self) -> Vec<u16> {
        let mut ports = self.manager_allowed_ports.clone();
        ports.sort_unstable();
        ports
    }
}

/// `first` byte class, then `rest` byte class, total length in `min..=max`.
fn is_token(s: &str, min: usize, max: usize, first: impl Fn(u8) -> bool, rest: impl Fn(u8) -> bool) -> bool {
    let b = s.as_bytes();
    (min..=max).contains(&b.len()) && b.first().is_some_and(|&c| first(c)) && b.iter().skip(1).all(|&c| rest(c))
}

/// RFC 1123 host name, lowercase only.
fn is_host_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    s.split('.').all(|label| {
        let b = label.as_bytes();
        (1..=63).contains(&b.len())
            && b.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            && b.first() != Some(&b'-')
            && b.last() != Some(&b'-')
    })
}

fn in_this_network(v4: Ipv4Addr) -> bool {
    v4.octets().first() == Some(&0)
}

fn check_target_ip(ip: IpAddr) -> Result<(), &'static str> {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || in_this_network(v4) {
                Err("target_ip_unspecified")
            } else if v4.is_loopback() {
                Err("target_ip_loopback")
            } else if v4.is_broadcast() {
                Err("target_ip_broadcast")
            } else if v4.is_multicast() {
                Err("target_ip_multicast")
            } else if v4.is_link_local() {
                Err("target_ip_link_local")
            } else {
                Ok(())
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                Err("target_ip_unspecified")
            } else if v6.is_loopback() {
                Err("target_ip_loopback")
            } else if v6.is_multicast() {
                Err("target_ip_multicast")
            } else if v6.is_unicast_link_local() {
                Err("target_ip_link_local")
            } else {
                Ok(())
            }
        }
    }
}

fn check_manager_ip(ip: IpAddr) -> Result<(), &'static str> {
    let bad = match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || in_this_network(v4) || v4.is_broadcast() || v4.is_multicast(),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast(),
    };
    if bad { Err("manager_ip_invalid") } else { Ok(()) }
}

fn check_ports(ports: &[u16]) -> Result<(), &'static str> {
    if ports.is_empty() {
        return Err("manager_ports_empty");
    }
    if ports.len() > MAX_MANAGER_PORTS {
        return Err("manager_ports_too_many");
    }
    if ports.contains(&0) {
        return Err("manager_port_zero");
    }
    let mut seen = ports.to_vec();
    seen.sort_unstable();
    seen.dedup();
    if seen.len() != ports.len() {
        return Err("manager_ports_duplicate");
    }
    Ok(())
}

/// Parse `aa:bb:cc:dd:ee:ff` (either case) into bytes.
fn parse_mac_any_case(s: &str) -> Option<[u8; 6]> {
    let b = s.as_bytes();
    if b.len() != 17 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, slot) in out.iter_mut().enumerate() {
        let at = i * 3;
        let pair = s.get(at..at + 2)?;
        if !pair.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        if i < 5 && b.get(at + 2) != Some(&b':') {
            return None;
        }
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

fn check_target_mac(mac: &str) -> Result<(), &'static str> {
    let bytes = parse_mac_any_case(mac).ok_or("target_mac_invalid")?;
    if mac.bytes().any(|c| c.is_ascii_uppercase()) {
        return Err("target_mac_not_canonical");
    }
    if bytes == [0u8; 6] {
        return Err("target_mac_zero");
    }
    if bytes == [0xffu8; 6] {
        return Err("target_mac_broadcast");
    }
    if bytes.first().is_some_and(|b| b & 1 == 1) {
        return Err("target_mac_multicast");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// nftables.
// ---------------------------------------------------------------------------------------------

/// The table this planner owns. Nothing outside it is ever named.
pub const NFT_QUARANTINE_TABLE: &str = "spud_quarantine";
/// IPv4 set of quarantined addresses (per-element kernel timeouts).
pub const NFT_SET_V4: &str = "quarantined_v4";
/// IPv6 set of quarantined addresses (per-element kernel timeouts).
pub const NFT_SET_V6: &str = "quarantined_v6";

/// Where the ruleset sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NftPlacement {
    /// On a Linux router or bridge: one `forward` chain.
    GatewayForward,
    /// On the target itself: `input` and `output` chains (loopback stays open).
    HostLocal,
}

fn nft_set_for(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => NFT_SET_V4,
        IpAddr::V6(_) => NFT_SET_V6,
    }
}

fn nft_family_kw(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "ip",
        IpAddr::V6(_) => "ip6",
    }
}

fn nft_table_and_sets(s: &mut String) {
    let t = NFT_QUARANTINE_TABLE;
    s.push_str(&format!("add table inet {t}\n"));
    s.push_str(&format!("add set inet {t} {NFT_SET_V4} {{ type ipv4_addr; flags timeout; }}\n"));
    s.push_str(&format!("add set inet {t} {NFT_SET_V6} {{ type ipv6_addr; flags timeout; }}\n"));
}

/// The quarantine script for `nft -f -`.
///
/// One atomic transaction: make the table and both sets if missing (never deleting either, so
/// other leases' elements survive), (re)make this placement's chains and flush them, write the
/// escape hatch first and the drops after, then add the target with its own kernel timeout of
/// `lease_secs`. Re-running it is harmless. Renewing a lease that is still in force is
/// [`build_nft_release_script`] followed by this script, since `add element` leaves an
/// existing element's timeout as it was.
///
/// The chains carry one manager's escape hatch; a later lease with a different port list
/// replaces it (all leases name the same manager in practice).
pub fn build_nft_quarantine_script(target: &QuarantineTarget, placement: NftPlacement) -> Result<String, &'static str> {
    target.validate()?;
    let ip = target.canonical_target_ip().ok_or("target_ip_missing")?;
    let manager = target.manager_ip.to_canonical();
    let mfam = nft_family_kw(manager);
    let ports = target.sorted_ports().iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
    let t = NFT_QUARANTINE_TABLE;
    let mut s = String::with_capacity(1024);
    s.push_str(&format!(
        "# spudguard quarantine lease {} host {} reason {}\n",
        target.lease_id, target.host_id, target.reason_code
    ));
    nft_table_and_sets(&mut s);
    enum EscapeDir {
        Forward,
        Input,
        Output,
    }
    let chains: &[(&str, Option<&str>, EscapeDir)] = match placement {
        NftPlacement::GatewayForward => &[("forward", None, EscapeDir::Forward)],
        NftPlacement::HostLocal => &[
            ("input", Some("iifname \"lo\" accept"), EscapeDir::Input),
            ("output", Some("oifname \"lo\" accept"), EscapeDir::Output),
        ],
    };
    for (chain, loopback, dir) in chains {
        s.push_str(&format!(
            "add chain inet {t} {chain} {{ type filter hook {chain} priority filter - 5; policy accept; }}\n"
        ));
        s.push_str(&format!("flush chain inet {t} {chain}\n"));
        if let Some(lo) = loopback {
            s.push_str(&format!("add rule inet {t} {chain} {lo}\n"));
        }
        // Management escape hatch: before any drop. Keep both outbound sensor uplink
        // (target -> manager:{ports}) and inbound manager repair-door/release
        // (manager -> target:{ports}) open, with both stateful replies and non-SYN ACK
        // replies (for pre-existing TCP sessions when Linux attaches nf_conntrack lazily
        // mid-stream on a host with no prior ct rules).
        match dir {
            EscapeDir::Forward => {
                s.push_str(&format!("add rule inet {t} {chain} {mfam} daddr {manager} tcp dport {{ {ports} }} accept\n"));
                s.push_str(&format!(
                    "add rule inet {t} {chain} {mfam} saddr {manager} tcp sport {{ {ports} }} tcp flags & (syn|ack) == ack accept\n"
                ));
                s.push_str(&format!("add rule inet {t} {chain} {mfam} saddr {manager} ct state established,related accept\n"));
                s.push_str(&format!("add rule inet {t} {chain} {mfam} saddr {manager} tcp dport {{ {ports} }} accept\n"));
                s.push_str(&format!(
                    "add rule inet {t} {chain} {mfam} daddr {manager} tcp sport {{ {ports} }} tcp flags & (syn|ack) == ack accept\n"
                ));
                s.push_str(&format!("add rule inet {t} {chain} {mfam} daddr {manager} ct state established,related accept\n"));
            }
            EscapeDir::Input => {
                s.push_str(&format!("add rule inet {t} {chain} {mfam} saddr {manager} tcp dport {{ {ports} }} accept\n"));
                s.push_str(&format!(
                    "add rule inet {t} {chain} {mfam} saddr {manager} tcp sport {{ {ports} }} tcp flags & (syn|ack) == ack accept\n"
                ));
                s.push_str(&format!("add rule inet {t} {chain} {mfam} saddr {manager} ct state established,related accept\n"));
                // RFC 4861 on-link IPv6 Neighbor Discovery (hop limit 255, code 0) so unicast NUD
                // and router advertisements survive a HostLocal lease.
                s.push_str(&format!(
                    "add rule inet {t} {chain} ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert }} icmpv6 code 0 accept\n"
                ));
            }
            EscapeDir::Output => {
                s.push_str(&format!("add rule inet {t} {chain} {mfam} daddr {manager} tcp dport {{ {ports} }} accept\n"));
                s.push_str(&format!(
                    "add rule inet {t} {chain} {mfam} daddr {manager} tcp sport {{ {ports} }} tcp flags & (syn|ack) == ack accept\n"
                ));
                s.push_str(&format!("add rule inet {t} {chain} {mfam} daddr {manager} ct state established,related accept\n"));
                // Drop userspace-socket traffic from @quarantined_v6 before kernel-only outbound
                // NS/NA (hoplimit 255 on output is a full routing budget, so raw CAP_NET_RAW
                // sockets must be blocked while Linux ndisc kernel sockets have no skuid).
                s.push_str(&format!(
                    "add rule inet {t} {chain} ip6 saddr @{NFT_SET_V6} meta skuid 0-4294967294 drop\n"
                ));
                s.push_str(&format!(
                    "add rule inet {t} {chain} ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} icmpv6 code 0 accept\n"
                ));
            }
        }
        // Drops.
        for (fam, set) in [("ip", NFT_SET_V4), ("ip6", NFT_SET_V6)] {
            s.push_str(&format!("add rule inet {t} {chain} {fam} saddr @{set} drop\n"));
            s.push_str(&format!("add rule inet {t} {chain} {fam} daddr @{set} drop\n"));
        }
    }
    s.push_str(&format!("add element inet {t} {} {{ {ip} timeout {}s }}\n", nft_set_for(ip), target.lease_secs));
    Ok(s)
}

/// The release script for `nft -f -`: removes the target from its set at once.
///
/// It first makes the table and sets if missing and adds the element without a timeout (a
/// no-op when it is present), so the `delete element` that follows succeeds whether the
/// lease is in force, already expired, or never existed. Chains are left alone.
pub fn build_nft_release_script(target: &QuarantineTarget) -> Result<String, &'static str> {
    target.validate()?;
    let ip = target.canonical_target_ip().ok_or("target_ip_missing")?;
    let t = NFT_QUARANTINE_TABLE;
    let set = nft_set_for(ip);
    let mut s = String::with_capacity(512);
    s.push_str(&format!("# spudguard release lease {} host {}\n", target.lease_id, target.host_id));
    nft_table_and_sets(&mut s);
    s.push_str(&format!("add element inet {t} {set} {{ {ip} }}\n"));
    s.push_str(&format!("delete element inet {t} {set} {{ {ip} }}\n"));
    Ok(s)
}

// ---------------------------------------------------------------------------------------------
// Proxmox VE.
// ---------------------------------------------------------------------------------------------

/// `qm`, Proxmox's guest tool.
pub const PVE_QM: &str = "/usr/sbin/qm";
/// `pve-firewall`, Proxmox's firewall tool.
pub const PVE_FIREWALL: &str = "/usr/sbin/pve-firewall";

/// One program and its arguments. Run without a shell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeArgv {
    /// Absolute program path.
    pub program: String,
    /// Arguments, each passed as one argv element.
    pub args: Vec<String>,
}

impl SafeArgv {
    fn new(program: &str, args: &[&str]) -> Self {
        SafeArgv { program: program.to_owned(), args: args.iter().map(|a| (*a).to_owned()).collect() }
    }
}

/// How to isolate one Proxmox guest and how to undo it.
///
/// Firewall mode (`firewall_rules_content` is `Some`): the executor saves the current
/// [`pve_guest_firewall_path`] file (if any), writes the content there, then runs
/// `apply_steps`; to release it puts the saved file back (or removes its own), then runs
/// `release_steps`. The Proxmox guest firewall has no timeout of its own, so the guardian must
/// release at lease end. It filters only NICs with `firewall=1`, and only while the datacenter
/// firewall is on; [`build_pve_quarantine_plan_with_nic`] checks the first when given the NIC.
///
/// VLAN mode (`firewall_rules_content` is `None`): `apply_steps` retags the NIC,
/// `release_steps` writes the NIC's original value back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PveIsolationPlan {
    /// Run in order to isolate.
    pub apply_steps: Vec<SafeArgv>,
    /// Run in order to release.
    pub release_steps: Vec<SafeArgv>,
    /// The guest firewall file body, firewall mode only.
    pub firewall_rules_content: Option<String>,
}

/// The Proxmox guest firewall file for `vmid`.
pub fn pve_guest_firewall_path(vmid: u32) -> String {
    format!("/etc/pve/firewall/{vmid}.fw")
}

fn is_pve_nic(nic: &str) -> bool {
    matches!(nic.as_bytes(), [b'n', b'e', b't', d] if (b'0'..=b'7').contains(d))
}

/// A parsed Proxmox NIC value (`virtio=AA:BB:..,bridge=vmbr0,firewall=1,tag=10`).
struct PveNic<'a> {
    original: &'a str,
    tokens: Vec<(&'a str, &'a str)>,
}

impl<'a> PveNic<'a> {
    fn parse(raw: &'a str) -> Result<Self, &'static str> {
        let original = raw.trim();
        if original.is_empty() || original.len() > 512 {
            return Err("pve_nic_value_invalid");
        }
        let mut tokens: Vec<(&str, &str)> = Vec::new();
        for part in original.split(',') {
            let (k, v) = part.split_once('=').ok_or("pve_nic_value_invalid")?;
            let key_ok = is_token(k, 1, 32, |b| b.is_ascii_lowercase() || b.is_ascii_digit(), |b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
            });
            let val_ok = v.len() <= 64
                && v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-' | b';' | b'/'));
            if !key_ok || !val_ok {
                return Err("pve_nic_value_invalid");
            }
            if tokens.iter().any(|(seen, _)| *seen == k) {
                return Err("pve_nic_value_invalid");
            }
            tokens.push((k, v));
        }
        if tokens.len() > 32 {
            return Err("pve_nic_value_invalid");
        }
        Ok(PveNic { original, tokens })
    }

    fn get(&self, key: &str) -> Option<&'a str> {
        self.tokens.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
    }

    /// The NIC's MAC: the first token (`<model>=<mac>`) or `macaddr=`.
    fn mac(&self) -> Option<[u8; 6]> {
        self.tokens.first().and_then(|(_, v)| parse_mac_any_case(v)).or_else(|| self.get("macaddr").and_then(parse_mac_any_case))
    }

    fn with_tag(&self, tag: u16) -> String {
        let tag = tag.to_string();
        let mut out: Vec<String> = Vec::with_capacity(self.tokens.len() + 1);
        let mut replaced = false;
        for (k, v) in &self.tokens {
            if *k == "tag" {
                out.push(format!("tag={tag}"));
                replaced = true;
            } else {
                out.push(format!("{k}={v}"));
            }
        }
        if !replaced {
            out.push(format!("tag={tag}"));
        }
        out.join(",")
    }
}

/// [`build_pve_quarantine_plan_with_nic`] without the NIC's current value.
///
/// Firewall mode works without it. VLAN mode is refused (`pve_vlan_needs_current_nic`):
/// `qm set --netN` replaces the whole NIC value, so neither the retag nor the release can be
/// written without knowing the current value.
pub fn build_pve_quarantine_plan(
    target: &QuarantineTarget,
    quarantine_vlan: Option<u16>,
    nic: &str,
) -> Result<PveIsolationPlan, &'static str> {
    build_pve_quarantine_plan_with_nic(target, quarantine_vlan, nic, None)
}

/// Plan the isolation of `target.proxmox_vmid` on its NIC `nic` (`net0`..`net7`).
///
/// `current_nic_value` is that NIC's present value from the guest's current config (the part
/// after `netN:`). When given it must parse, name a bridge, carry the target's MAC (if the
/// target names one) and, in firewall mode, have `firewall=1`. In VLAN mode it is required and
/// must have no `trunks=` and not already be on the quarantine VLAN.
pub fn build_pve_quarantine_plan_with_nic(
    target: &QuarantineTarget,
    quarantine_vlan: Option<u16>,
    nic: &str,
    current_nic_value: Option<&str>,
) -> Result<PveIsolationPlan, &'static str> {
    target.validate()?;
    let vmid = target.proxmox_vmid.ok_or("proxmox_vmid_missing")?;
    if !is_pve_nic(nic) {
        return Err("pve_nic_invalid");
    }
    if let Some(tag) = quarantine_vlan
        && !(MIN_QUARANTINE_VLAN..=MAX_QUARANTINE_VLAN).contains(&tag)
    {
        return Err("quarantine_vlan_out_of_range");
    }
    let parsed = match current_nic_value {
        Some(raw) => {
            let p = PveNic::parse(raw)?;
            if p.get("bridge").is_none() {
                return Err("pve_nic_no_bridge");
            }
            if let Some(mac) = &target.target_mac
                && p.mac() != parse_mac_any_case(mac)
            {
                return Err("pve_nic_mac_mismatch");
            }
            Some(p)
        }
        None => None,
    };
    let vmid_s = vmid.to_string();
    match quarantine_vlan {
        None => {
            if let Some(p) = &parsed
                && p.get("firewall") != Some("1")
            {
                return Err("pve_nic_firewall_off");
            }
            let compile = SafeArgv::new(PVE_FIREWALL, &["compile"]);
            Ok(PveIsolationPlan {
                apply_steps: vec![compile.clone()],
                release_steps: vec![compile],
                firewall_rules_content: Some(pve_firewall_content(target, vmid, nic)),
            })
        }
        Some(tag) => {
            let p = parsed.ok_or("pve_vlan_needs_current_nic")?;
            if p.get("trunks").is_some() {
                return Err("pve_nic_has_trunks");
            }
            if p.get("tag") == Some(tag.to_string().as_str()) {
                return Err("pve_nic_already_on_quarantine_vlan");
            }
            let flag = format!("--{nic}");
            let tagged = p.with_tag(tag);
            Ok(PveIsolationPlan {
                apply_steps: vec![SafeArgv::new(PVE_QM, &["set", &vmid_s, &flag, &tagged])],
                release_steps: vec![SafeArgv::new(PVE_QM, &["set", &vmid_s, &flag, p.original])],
                firewall_rules_content: None,
            })
        }
    }
}

fn pve_firewall_content(target: &QuarantineTarget, vmid: u32, nic: &str) -> String {
    let manager = target.manager_ip.to_canonical();
    let mut s = String::with_capacity(512);
    s.push_str(&format!(
        "# spudguard quarantine lease {} host {} vmid {vmid} reason {}\n",
        target.lease_id, target.host_id, target.reason_code
    ));
    s.push_str(&format!("# released by the guardian after {} s; no firewall-side timeout\n", target.lease_secs));
    s.push_str("[OPTIONS]\n\nenable: 1\npolicy_in: DROP\npolicy_out: DROP\n\n[RULES]\n\n");
    for port in target.sorted_ports() {
        s.push_str(&format!("OUT ACCEPT -i {nic} -dest {manager} -p tcp -dport {port}\n"));
    }
    s.push_str(&format!("IN ACCEPT -i {nic} -source {manager} -p tcp\n"));
    s
}

// ---------------------------------------------------------------------------------------------
// Network-host HTTP descriptors.
// ---------------------------------------------------------------------------------------------

/// What a driver is asked to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverAction {
    /// Isolate the target.
    Quarantine,
    /// Undo the isolation.
    Release,
    /// Read whether it is isolated.
    Status,
}

impl DriverAction {
    fn as_str(self) -> &'static str {
        match self {
            DriverAction::Quarantine => "quarantine",
            DriverAction::Release => "release",
            DriverAction::Status => "status",
        }
    }
}

/// One HTTP request for `spudd`'s driver: method, path under the configured base URL, and
/// body. The driver adds the host, credentials and (for the webhook) the signature headers.
/// A `GET` has an empty body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkDriverHttpSpec {
    /// `GET`, `POST`, `PATCH` or `DELETE`.
    pub method: &'static str,
    /// Absolute path (and fixed query), built only from checked values.
    pub path: String,
    /// Always `application/json`.
    pub content_type: &'static str,
    /// Canonical JSON body, or empty for a bodiless request.
    pub body_json: String,
}

/// The content type of every descriptor.
pub const CONTENT_TYPE_JSON: &str = "application/json";
/// The webhook envelope's schema name.
pub const WEBHOOK_SCHEMA: &str = "spudguard.network-host-action.v1";
/// Webhook timestamp header (same as SpudGuard's escalation webhook).
pub const WEBHOOK_TIMESTAMP_HEADER: &str = "x-spudguard-timestamp";
/// Webhook signature header: `sha256=` and the hex HMAC-SHA256 of `<timestamp>.<body>`.
pub const WEBHOOK_SIGNATURE_HEADER: &str = "x-spudguard-signature-256";
/// The anonymous ubus session id; the driver replaces `params[0]` in the parsed body with its
/// own session, never by editing the text.
pub const UBUS_SESSION_PLACEHOLDER: &str = "00000000000000000000000000000000";
/// The rpcd object an OpenWrt quarantine plugin exposes.
pub const OPENWRT_UBUS_OBJECT: &str = "spudguard_quarantine";

fn spec(method: &'static str, path: String, body: Option<Value>) -> NetworkDriverHttpSpec {
    NetworkDriverHttpSpec {
        method,
        path,
        content_type: CONTENT_TYPE_JSON,
        body_json: body.map(|v| canonical::to_string(&v)).unwrap_or_default(),
    }
}

fn obj<const N: usize>(pairs: [(&str, Value); N]) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Map>())
}

fn ports_value(target: &QuarantineTarget) -> Value {
    Value::Array(target.sorted_ports().into_iter().map(Value::from).collect())
}

/// A UniFi site id: `[A-Za-z0-9][A-Za-z0-9_-]{0,63}`.
fn check_site(site: &str) -> Result<(), &'static str> {
    if is_token(site, 1, 64, |b| b.is_ascii_alphanumeric(), |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) {
        Ok(())
    } else {
        Err("site_invalid")
    }
}

/// An OPNsense/pfSense alias name: `[A-Za-z][A-Za-z0-9_]{0,31}`.
fn check_alias(alias: &str) -> Result<(), &'static str> {
    if is_token(alias, 1, 32, |b| b.is_ascii_alphabetic(), |b| b.is_ascii_alphanumeric() || b == b'_') {
        Ok(())
    } else {
        Err("alias_invalid")
    }
}

/// A RouterOS address-list name: `[A-Za-z0-9][A-Za-z0-9_-]{0,63}`.
fn check_list(list: &str) -> Result<(), &'static str> {
    if is_token(list, 1, 64, |b| b.is_ascii_alphanumeric(), |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) {
        Ok(())
    } else {
        Err("list_invalid")
    }
}

fn need_ip(target: &QuarantineTarget) -> Result<IpAddr, &'static str> {
    target.validate()?;
    target.canonical_target_ip().ok_or("target_ip_missing")
}

/// UniFi Network (local controller, UniFi OS path prefix): block, unblock or read one station.
///
/// Status reads `stat/user/<mac>` (known clients, which carries `blocked`), not `stat/sta`
/// (connected clients only, where a blocked station is simply absent).
pub fn build_unifi_spec(site: &str, target: &QuarantineTarget, action: DriverAction) -> Result<NetworkDriverHttpSpec, &'static str> {
    check_site(site)?;
    target.validate()?;
    let mac = target.target_mac.as_deref().ok_or("target_mac_missing")?;
    let base = format!("/proxy/network/api/s/{site}");
    Ok(match action {
        DriverAction::Quarantine | DriverAction::Release => {
            let cmd = if action == DriverAction::Quarantine { "block-sta" } else { "unblock-sta" };
            spec("POST", format!("{base}/cmd/stamgr"), Some(obj([("cmd", cmd.into()), ("mac", mac.into())])))
        }
        DriverAction::Status => spec("GET", format!("{base}/stat/user/{mac}"), None),
    })
}

/// OPNsense firewall alias utility: add the address to, delete it from, or list the alias.
pub fn build_opnsense_spec(alias_name: &str, target: &QuarantineTarget, action: DriverAction) -> Result<NetworkDriverHttpSpec, &'static str> {
    check_alias(alias_name)?;
    let ip = need_ip(target)?;
    let body = || Some(obj([("address", ip.to_string().into())]));
    Ok(match action {
        DriverAction::Quarantine => spec("POST", format!("/api/firewall/alias_util/add/{alias_name}"), body()),
        DriverAction::Release => spec("POST", format!("/api/firewall/alias_util/delete/{alias_name}"), body()),
        DriverAction::Status => spec("GET", format!("/api/firewall/alias_util/list/{alias_name}"), None),
    })
}

/// pfSense REST API v2: look the quarantine alias up by name.
///
/// Only `Status` is built here (`GET /api/v2/firewall/aliases?name=<alias>`). A change needs
/// the alias's numeric `id`, which only the device knows: `Quarantine` and `Release` are
/// refused (`pfsense_needs_alias_id`); read the id from the status reply and use
/// [`build_pfsense_change_spec`].
pub fn build_pfsense_spec(alias_name: &str, target: &QuarantineTarget, action: DriverAction) -> Result<NetworkDriverHttpSpec, &'static str> {
    check_alias(alias_name)?;
    need_ip(target)?;
    match action {
        DriverAction::Status => Ok(spec("GET", format!("/api/v2/firewall/aliases?name={alias_name}"), None)),
        DriverAction::Quarantine | DriverAction::Release => Err("pfsense_needs_alias_id"),
    }
}

/// pfSense REST API v2: append the address to (or remove it from) alias `alias_id`'s address
/// array with `PATCH /api/v2/firewall/alias` and `append`/`remove`, applying at once. `Status`
/// is [`build_pfsense_spec`].
pub fn build_pfsense_change_spec(alias_id: u32, target: &QuarantineTarget, action: DriverAction) -> Result<NetworkDriverHttpSpec, &'static str> {
    let ip = need_ip(target)?;
    let mode = match action {
        DriverAction::Quarantine => "append",
        DriverAction::Release => "remove",
        DriverAction::Status => return Err("pfsense_status_uses_lookup"),
    };
    let body = obj([
        ("id", alias_id.into()),
        ("address", Value::Array(vec![ip.to_string().into()])),
        (mode, true.into()),
        ("apply", true.into()),
    ]);
    Ok(spec("PATCH", "/api/v2/firewall/alias".to_owned(), Some(body)))
}

/// The address-list comment that marks a SpudGuard entry.
fn mikrotik_comment(target: &QuarantineTarget) -> String {
    format!("spudguard:{}", target.lease_id)
}

/// MikroTik RouterOS v7 REST: add the address to `list_name` with the router's own timeout
/// (`<lease_secs>s`), or find it.
///
/// `Release` needs the entry's `.id`, which only the router knows: it is refused
/// (`mikrotik_release_needs_entry_id`); read the id from the status reply and use
/// [`build_mikrotik_release_spec`]. Leaving the entry alone also ends it, at its timeout.
pub fn build_mikrotik_spec(list_name: &str, target: &QuarantineTarget, action: DriverAction) -> Result<NetworkDriverHttpSpec, &'static str> {
    check_list(list_name)?;
    let ip = need_ip(target)?;
    let comment = mikrotik_comment(target);
    match action {
        DriverAction::Quarantine => Ok(spec(
            "POST",
            "/rest/ip/firewall/address-list/add".to_owned(),
            Some(obj([
                ("list", list_name.into()),
                ("address", ip.to_string().into()),
                ("timeout", format!("{}s", target.lease_secs).into()),
                ("comment", comment.into()),
            ])),
        )),
        DriverAction::Status => Ok(spec(
            "POST",
            "/rest/ip/firewall/address-list/print".to_owned(),
            Some(obj([
                (
                    ".query",
                    Value::Array(vec![
                        format!("list={list_name}").into(),
                        format!("address={ip}").into(),
                        format!("comment={comment}").into(),
                    ]),
                ),
                (
                    ".proplist",
                    Value::Array(vec![".id".into(), "list".into(), "address".into(), "timeout".into(), "comment".into()]),
                ),
            ])),
        )),
        DriverAction::Release => Err("mikrotik_release_needs_entry_id"),
    }
}

/// MikroTik RouterOS v7 REST: remove address-list entry `entry_id` (`*` and 1..=16 hex
/// digits, as RouterOS prints it).
pub fn build_mikrotik_release_spec(target: &QuarantineTarget, entry_id: &str) -> Result<NetworkDriverHttpSpec, &'static str> {
    need_ip(target)?;
    let ok = entry_id.strip_prefix('*').is_some_and(|hex| (1..=16).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    if !ok {
        return Err("entry_id_invalid");
    }
    Ok(spec("DELETE", format!("/rest/ip/firewall/address-list/{entry_id}"), None))
}

/// OpenWrt `ubus` JSON-RPC over uhttpd (`POST /ubus`) to an rpcd plugin object
/// [`OPENWRT_UBUS_OBJECT`] with methods `quarantine`, `release` and `status`. The session id
/// is [`UBUS_SESSION_PLACEHOLDER`].
pub fn build_openwrt_spec(target: &QuarantineTarget, action: DriverAction) -> Result<NetworkDriverHttpSpec, &'static str> {
    let ip = need_ip(target)?;
    let args = match action {
        DriverAction::Quarantine => obj([
            ("ip", ip.to_string().into()),
            ("lease_id", target.lease_id.as_str().into()),
            ("lease_secs", target.lease_secs.into()),
            ("manager_ip", target.manager_ip.to_canonical().to_string().into()),
            ("manager_ports", ports_value(target)),
        ]),
        DriverAction::Release | DriverAction::Status => {
            obj([("ip", ip.to_string().into()), ("lease_id", target.lease_id.as_str().into())])
        }
    };
    let body = obj([
        ("jsonrpc", "2.0".into()),
        ("id", 1u32.into()),
        ("method", "call".into()),
        (
            "params",
            Value::Array(vec![UBUS_SESSION_PLACEHOLDER.into(), OPENWRT_UBUS_OBJECT.into(), action.as_str().into(), args]),
        ),
    ]);
    Ok(spec("POST", "/ubus".to_owned(), Some(body)))
}

/// OpenWrt 22.03+ (`fw4` / `nftables`) gateway quarantine or release script with kernel-side
/// `timeout <lease_secs>s` auto-expiry and mandatory manager escape-hatch rules before any drop.
pub fn build_openwrt_nft_script(target: &QuarantineTarget, action: DriverAction) -> Result<String, &'static str> {
    match action {
        DriverAction::Quarantine => build_nft_quarantine_script(target, NftPlacement::GatewayForward),
        DriverAction::Release => build_nft_release_script(target),
        DriverAction::Status => Err("openwrt_nft_status_uses_set_list"),
    }
}

/// Generic signed webhook for any other firewall, switch, hypervisor or cloud: `POST /` under
/// the configured URL with the [`WEBHOOK_SCHEMA`] envelope. Sign the body with
/// [`sign_webhook_body`].
pub fn build_webhook_spec(target: &QuarantineTarget, action: DriverAction) -> Result<NetworkDriverHttpSpec, &'static str> {
    target.validate()?;
    let body = obj([
        ("schema", WEBHOOK_SCHEMA.into()),
        ("action", action.as_str().into()),
        ("lease_id", target.lease_id.as_str().into()),
        ("host_id", target.host_id.as_str().into()),
        ("target_ip", target.canonical_target_ip().map(|ip| ip.to_string()).into()),
        ("target_mac", target.target_mac.clone().into()),
        ("proxmox_vmid", target.proxmox_vmid.into()),
        ("proxmox_node", target.proxmox_node.clone().into()),
        ("lease_secs", target.lease_secs.into()),
        ("manager_ip", target.manager_ip.to_canonical().to_string().into()),
        ("manager_allowed_ports", ports_value(target)),
        ("reason_code", target.reason_code.as_str().into()),
    ]);
    Ok(spec("POST", "/".to_owned(), Some(body)))
}

/// [`WEBHOOK_SIGNATURE_HEADER`]'s value: `sha256=` and the lowercase hex HMAC-SHA256, keyed by
/// `secret`, of the decimal `timestamp`, a full stop, and `body`. The same contract as
/// SpudGuard's escalation webhook.
pub fn sign_webhook_body(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    // HMAC accepts a key of any length, so this never fails.
    let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(secret) else {
        return String::new();
    };
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

#[cfg(test)]
#[path = "quarantine_host_tests.rs"]
mod tests;
