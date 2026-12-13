//! Address scope: where an address lives (loopback, LAN, CGNAT, documentation, public, …).
//!
//! Written from the IANA IPv4 and IPv6 Special-Purpose Address Registries (RFC 6890 and its
//! updates) and RFC 1918, 4193, 5737, 3849, 9637, 2544, 5180 and 6598. Pure functions, no I/O.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Where an address lives, most specific first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpScope {
    /// Inside one of the site's own networks (the caller's list).
    SiteInside,
    /// `127.0.0.0/8` or `::1`.
    Loopback,
    /// RFC 1918 private IPv4 (`10/8`, `172.16/12`, `192.168/16`).
    LanPrivate,
    /// IPv6 unique local addresses, `fc00::/7` (RFC 4193).
    UniqueLocal,
    /// Shared address space `100.64.0.0/10` (RFC 6598): carrier-grade NAT, Tailscale.
    SharedCgnat,
    /// `169.254.0.0/16` or `fe80::/10`.
    LinkLocal,
    /// `224.0.0.0/4` or `ff00::/8`.
    Multicast,
    /// The limited broadcast address `255.255.255.255`.
    Broadcast,
    /// `0.0.0.0` or `::`.
    Unspecified,
    /// Documentation ranges: RFC 5737 IPv4, `2001:db8::/32` (RFC 3849), `3fff::/20` (RFC 9637).
    Documentation,
    /// Benchmarking ranges: `198.18.0.0/15` (RFC 2544), `2001:2::/48` (RFC 5180).
    Benchmarking,
    /// Any other special-purpose or unallocated range (`0/8`, `240/4`, `192.0.0/24`, IPv6 outside
    /// `2000::/3`, …).
    Reserved,
    /// A globally routable unicast address.
    Public,
}

impl IpScope {
    /// Every scope, in declaration order.
    pub const ALL: [IpScope; 13] = [
        IpScope::SiteInside,
        IpScope::Loopback,
        IpScope::LanPrivate,
        IpScope::UniqueLocal,
        IpScope::SharedCgnat,
        IpScope::LinkLocal,
        IpScope::Multicast,
        IpScope::Broadcast,
        IpScope::Unspecified,
        IpScope::Documentation,
        IpScope::Benchmarking,
        IpScope::Reserved,
        IpScope::Public,
    ];

    /// Stable snake_case code (the serde name).
    pub fn code(&self) -> &'static str {
        match self {
            IpScope::SiteInside => "site_inside",
            IpScope::Loopback => "loopback",
            IpScope::LanPrivate => "lan_private",
            IpScope::UniqueLocal => "unique_local",
            IpScope::SharedCgnat => "shared_cgnat",
            IpScope::LinkLocal => "link_local",
            IpScope::Multicast => "multicast",
            IpScope::Broadcast => "broadcast",
            IpScope::Unspecified => "unspecified",
            IpScope::Documentation => "documentation",
            IpScope::Benchmarking => "benchmarking",
            IpScope::Reserved => "reserved",
            IpScope::Public => "public",
        }
    }

    /// Short human label for an operator screen.
    pub fn label(&self) -> &'static str {
        match self {
            IpScope::SiteInside => "Site inside",
            IpScope::Loopback => "Loopback",
            IpScope::LanPrivate => "LAN (RFC 1918)",
            IpScope::UniqueLocal => "Unique local (IPv6 ULA)",
            IpScope::SharedCgnat => "Tailscale / CGNAT",
            IpScope::LinkLocal => "Link-local",
            IpScope::Multicast => "Multicast",
            IpScope::Broadcast => "Broadcast",
            IpScope::Unspecified => "Unspecified",
            IpScope::Documentation => "Documentation range",
            IpScope::Benchmarking => "Benchmarking range",
            IpScope::Reserved => "Reserved",
            IpScope::Public => "Public",
        }
    }

    /// True only for [`IpScope::Public`].
    pub fn is_public(&self) -> bool {
        matches!(self, IpScope::Public)
    }

    /// Parse a [`IpScope::code`].
    pub fn parse(code: &str) -> Option<IpScope> {
        IpScope::ALL.into_iter().find(|s| s.code() == code)
    }
}

impl fmt::Display for IpScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Why a CIDR string was refused. Codes are fixed; the input is never echoed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CidrError {
    /// Empty, too long, or not an address.
    BadAddress,
    /// The prefix length is not a number or is longer than the address.
    BadPrefix,
}

impl CidrError {
    /// Stable snake_case code.
    pub fn code(self) -> &'static str {
        match self {
            CidrError::BadAddress => "cidr_bad_address",
            CidrError::BadPrefix => "cidr_bad_prefix",
        }
    }
}

impl fmt::Display for CidrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for CidrError {}

/// Longest CIDR text accepted by [`IpCidr::parse`].
pub const MAX_CIDR_TEXT: usize = 64;

/// An IP network: an address and a prefix length, without any outside crate.
///
/// [`IpCidr::parse`] and [`IpCidr::new`] clear the host bits, so `addr` is the network address.
/// A value built by hand or deserialized may carry a prefix longer than its family; such a value
/// contains nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IpCidr {
    /// Network address (host bits cleared by the constructors).
    pub addr: IpAddr,
    /// Prefix length: 0..=32 for IPv4, 0..=128 for IPv6.
    pub prefix_len: u8,
}

/// The IPv4 address inside an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`), else the address.
pub fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn mask_v4(prefix_len: u8) -> u32 {
    if prefix_len == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix_len.min(32))) }
}

fn mask_v6(prefix_len: u8) -> u128 {
    if prefix_len == 0 { 0 } else { u128::MAX << (128 - u32::from(prefix_len.min(128))) }
}

fn in_v4(ip: Ipv4Addr, net: [u8; 4], prefix_len: u8) -> bool {
    let m = mask_v4(prefix_len);
    u32::from(ip) & m == u32::from(Ipv4Addr::from(net)) & m
}

fn in_v6(ip: Ipv6Addr, net: u128, prefix_len: u8) -> bool {
    let m = mask_v6(prefix_len);
    u128::from(ip) & m == net & m
}

impl IpCidr {
    /// A network from an address and prefix length; IPv4-mapped IPv6 addresses become IPv4
    /// (their prefix shortened by 96). `None` when the prefix is longer than the family.
    pub fn new(addr: IpAddr, prefix_len: u8) -> Option<IpCidr> {
        let (addr, prefix_len) = match addr {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) if prefix_len >= 96 => (IpAddr::V4(v4), prefix_len - 96),
                _ => (IpAddr::V6(v6), prefix_len),
            },
            v4 => (v4, prefix_len),
        };
        match addr {
            IpAddr::V4(v4) if prefix_len <= 32 => {
                Some(IpCidr { addr: IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask_v4(prefix_len))), prefix_len })
            }
            IpAddr::V6(v6) if prefix_len <= 128 => {
                Some(IpCidr { addr: IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask_v6(prefix_len))), prefix_len })
            }
            _ => None,
        }
    }

    /// Parse `addr/len` or a bare address (a host network: `/32` or `/128`). Surrounding
    /// whitespace is ignored; host bits are cleared.
    pub fn parse(text: &str) -> Result<IpCidr, CidrError> {
        let text = text.trim();
        if text.is_empty() || text.len() > MAX_CIDR_TEXT {
            return Err(CidrError::BadAddress);
        }
        let (addr_text, len_text) = match text.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (text, None),
        };
        let addr: IpAddr = addr_text.parse().map_err(|_| CidrError::BadAddress)?;
        let width: u8 = if addr.is_ipv4() { 32 } else { 128 };
        let prefix_len = match len_text {
            None => width,
            Some(l) => {
                if l.is_empty() || l.len() > 3 || !l.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(CidrError::BadPrefix);
                }
                l.parse::<u8>().map_err(|_| CidrError::BadPrefix)?
            }
        };
        if prefix_len > width {
            return Err(CidrError::BadPrefix);
        }
        IpCidr::new(addr, prefix_len).ok_or(CidrError::BadPrefix)
    }

    /// Whether `ip` is inside this network. IPv4-mapped IPv6 addresses match IPv4 networks; a
    /// prefix longer than the family matches nothing.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (unmap(self.addr), unmap(ip)) {
            (IpAddr::V4(net), IpAddr::V4(a)) => self.prefix_len <= 32 && in_v4(a, net.octets(), self.prefix_len),
            (IpAddr::V6(net), IpAddr::V6(a)) => self.prefix_len <= 128 && in_v6(a, u128::from(net), self.prefix_len),
            _ => false,
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl std::str::FromStr for IpCidr {
    type Err = CidrError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        IpCidr::parse(s)
    }
}

/// The scope of an IPv4 address, ignoring site networks.
fn scope_v4(ip: Ipv4Addr) -> IpScope {
    let o = ip.octets();
    let is = |net: [u8; 4], len: u8| in_v4(ip, net, len);
    if ip.is_unspecified() {
        IpScope::Unspecified
    } else if ip.is_broadcast() {
        IpScope::Broadcast
    } else if o.first() == Some(&127) {
        IpScope::Loopback
    } else if is([224, 0, 0, 0], 4) {
        IpScope::Multicast
    } else if is([10, 0, 0, 0], 8) || is([172, 16, 0, 0], 12) || is([192, 168, 0, 0], 16) {
        IpScope::LanPrivate
    } else if is([100, 64, 0, 0], 10) {
        IpScope::SharedCgnat
    } else if is([169, 254, 0, 0], 16) {
        IpScope::LinkLocal
    } else if is([192, 0, 2, 0], 24) || is([198, 51, 100, 0], 24) || is([203, 0, 113, 0], 24) {
        IpScope::Documentation
    } else if is([198, 18, 0, 0], 15) {
        IpScope::Benchmarking
    } else if is([0, 0, 0, 0], 8) || is([192, 0, 0, 0], 24) || is([192, 88, 99, 0], 24) || is([240, 0, 0, 0], 4) {
        // "This network", IETF protocol assignments, the deprecated 6to4 relay anycast, and the
        // former class E.
        IpScope::Reserved
    } else {
        IpScope::Public
    }
}

/// The scope of a (non-mapped) IPv6 address, ignoring site networks.
fn scope_v6(ip: Ipv6Addr) -> IpScope {
    let is = |net: u128, len: u8| in_v6(ip, net, len);
    if ip.is_unspecified() {
        IpScope::Unspecified
    } else if ip.is_loopback() {
        IpScope::Loopback
    } else if is(0xff00 << 112, 8) {
        IpScope::Multicast
    } else if is(0xfe80 << 112, 10) {
        IpScope::LinkLocal
    } else if is(0xfc00 << 112, 7) {
        IpScope::UniqueLocal
    } else if is(0x2001_0db8 << 96, 32) || is(0x3fff << 112, 20) {
        IpScope::Documentation
    } else if is(0x2001_0002u128 << 96, 48) {
        IpScope::Benchmarking
    } else if is(0x2001 << 112, 23) || !is(0x2000 << 112, 3) {
        // IETF protocol assignments (Teredo, ORCHID, AMT, …) and everything outside the global
        // unicast block (IPv4-compatible, NAT64, discard-only, deprecated site-local, …).
        IpScope::Reserved
    } else {
        IpScope::Public
    }
}

/// The scope of an address, ignoring site networks (IPv4-mapped IPv6 is unwrapped first).
pub fn builtin_scope(ip: IpAddr) -> IpScope {
    match unmap(ip) {
        IpAddr::V4(v4) => scope_v4(v4),
        IpAddr::V6(v6) => scope_v6(v6),
    }
}

/// Classify an address. IPv4-mapped IPv6 addresses are unwrapped first. An address inside one of
/// `site_nets` is [`IpScope::SiteInside`], unless it is unspecified, loopback, multicast or
/// broadcast (a site list never relabels those).
pub fn classify_scope(ip: IpAddr, site_nets: &[IpCidr]) -> IpScope {
    let ip = unmap(ip);
    let base = builtin_scope(ip);
    let never_site = matches!(base, IpScope::Unspecified | IpScope::Loopback | IpScope::Multicast | IpScope::Broadcast);
    if !never_site && site_nets.iter().any(|n| n.contains(ip)) { IpScope::SiteInside } else { base }
}
