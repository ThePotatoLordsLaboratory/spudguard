//! Regional Internet Registry (RIR) region of a public address, from built-in IANA tables.
//!
//! The IPv4 table holds one designation per `/8` and the IPv6 table the IANA unicast address
//! assignments, both transcribed from the IANA "IPv4 Address Space Registry" and "IPv6 Global
//! Unicast Address Assignments" as published in December 2026. A `/8` marked LEGACY is
//! [`RirRegion::Legacy`]; [`legacy_administrator`] names the RIR whose whois serves it. A region
//! says who allocated the block, not where a host is: use a MaxMind DB for location.

use super::scope::{IpScope, builtin_scope, unmap};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Who allocated a block of public address space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RirRegion {
    /// American Registry for Internet Numbers: North America.
    Arin,
    /// RIPE Network Coordination Centre: Europe, the Middle East and Central Asia.
    RipeNcc,
    /// Asia-Pacific Network Information Centre.
    Apnic,
    /// Latin America and Caribbean Network Information Centre.
    Lacnic,
    /// African Network Information Centre.
    Afrinic,
    /// Pre-RIR ("legacy") space assigned directly by early registries; see
    /// [`legacy_administrator`].
    Legacy,
    /// Public-looking space that IANA has not allocated to any RIR.
    Reserved,
}

impl RirRegion {
    /// Every region, in declaration order.
    pub const ALL: [RirRegion; 7] = [
        RirRegion::Arin,
        RirRegion::RipeNcc,
        RirRegion::Apnic,
        RirRegion::Lacnic,
        RirRegion::Afrinic,
        RirRegion::Legacy,
        RirRegion::Reserved,
    ];

    /// Short upper-case code: `ARIN`, `RIPE`, `APNIC`, `LACNIC`, `AFRINIC`, `LEGACY`, `RESERVED`.
    pub fn code(&self) -> &'static str {
        match self {
            RirRegion::Arin => "ARIN",
            RirRegion::RipeNcc => "RIPE",
            RirRegion::Apnic => "APNIC",
            RirRegion::Lacnic => "LACNIC",
            RirRegion::Afrinic => "AFRINIC",
            RirRegion::Legacy => "LEGACY",
            RirRegion::Reserved => "RESERVED",
        }
    }

    /// Human label naming the service region.
    pub fn region_label(&self) -> &'static str {
        match self {
            RirRegion::Arin => "North America (ARIN)",
            RirRegion::RipeNcc => "Europe / Middle East (RIPE)",
            RirRegion::Apnic => "Asia-Pacific (APNIC)",
            RirRegion::Lacnic => "Latin America (LACNIC)",
            RirRegion::Afrinic => "Africa (AFRINIC)",
            RirRegion::Legacy => "Legacy (pre-RIR) space",
            RirRegion::Reserved => "Unallocated (IANA reserve)",
        }
    }

    /// Parse a [`RirRegion::code`] (case-insensitive; `RIPE NCC` is accepted too).
    pub fn parse(code: &str) -> Option<RirRegion> {
        let c = code.trim();
        if c.eq_ignore_ascii_case("RIPE NCC") {
            return Some(RirRegion::RipeNcc);
        }
        RirRegion::ALL.into_iter().find(|r| r.code().eq_ignore_ascii_case(c))
    }
}

impl fmt::Display for RirRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// One `/8` of the IANA IPv4 registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    /// ALLOCATED to an RIR.
    Rir(RirRegion),
    /// LEGACY, served by this RIR's whois.
    Legacy(RirRegion),
    /// RESERVED (local identification, private use, loopback, multicast, future use).
    Iana,
}

const AR: Slot = Slot::Rir(RirRegion::Arin);
const RI: Slot = Slot::Rir(RirRegion::RipeNcc);
const AP: Slot = Slot::Rir(RirRegion::Apnic);
const LA: Slot = Slot::Rir(RirRegion::Lacnic);
const AF: Slot = Slot::Rir(RirRegion::Afrinic);
const LAR: Slot = Slot::Legacy(RirRegion::Arin);
const LRI: Slot = Slot::Legacy(RirRegion::RipeNcc);
const LAP: Slot = Slot::Legacy(RirRegion::Apnic);
const LLA: Slot = Slot::Legacy(RirRegion::Lacnic);
const LAF: Slot = Slot::Legacy(RirRegion::Afrinic);
const IA: Slot = Slot::Iana;

/// The IANA IPv4 Address Space Registry, one entry per `/8`, index = first octet.
#[rustfmt::skip]
const IPV4_SLASH8: [Slot; 256] = [
    //  0    1    2    3    4    5    6    7    8    9
    IA,  AP,  RI,  LAR, LAR, RI,  LAR, LAR, LAR, LAR, //   0-9
    IA,  LAR, LAR, LAR, AP,  LAR, LAR, LAR, LAR, LAR, //  10-19
    LAR, LAR, LAR, AR,  AR,  LRI, LAR, AP,  LAR, LAR, //  20-29
    LAR, RI,  LAR, LAR, LAR, LAR, AP,  RI,  LAR, AP,  //  30-39
    LAR, AF,  AP,  LAP, LAR, LAR, RI,  LAR, LAR, AP,  //  40-49
    AR,  LRI, LAR, LRI, LAR, LAR, LAR, LRI, AP,  AP,  //  50-59
    AP,  AP,  RI,  AR,  AR,  AR,  AR,  AR,  AR,  AR,  //  60-69
    AR,  AR,  AR,  AR,  AR,  AR,  AR,  RI,  RI,  RI,  //  70-79
    RI,  RI,  RI,  RI,  RI,  RI,  RI,  RI,  RI,  RI,  //  80-89
    RI,  RI,  RI,  RI,  RI,  RI,  AR,  AR,  AR,  AR,  //  90-99
    AR,  AP,  AF,  AP,  AR,  AF,  AP,  AR,  AR,  RI,  // 100-109
    AP,  AP,  AP,  AP,  AP,  AP,  AP,  AP,  AP,  AP,  // 110-119
    AP,  AP,  AP,  AP,  AP,  AP,  AP,  IA,  LAR, LAR, // 120-129
    LAR, LAR, LAR, LAP, LAR, LAR, LAR, LAR, LAR, LAR, // 130-139
    LAR, LRI, LAR, LAR, LAR, LRI, LAR, LAR, LAR, LAR, // 140-149
    LAP, LRI, LAR, LAP, LAF, LAR, LAR, LAR, LAR, LAR, // 150-159
    LAR, LAR, LAR, LAP, LAR, LAR, LAR, LAR, LAR, LAR, // 160-169
    LAR, LAP, LAR, AR,  AR,  AP,  RI,  LA,  RI,  LA,  // 170-179
    AP,  LA,  AP,  AP,  AR,  RI,  LA,  LA,  LRI, LA,  // 180-189
    LA,  LLA, LAR, RI,  RI,  RI,  LAF, AF,  LAR, AR,  // 190-199
    LA,  LA,  AP,  AP,  AR,  AR,  AR,  AR,  AR,  AR,  // 200-209
    AP,  AP,  RI,  RI,  LAR, LAR, AR,  RI,  AP,  AP,  // 210-219
    AP,  AP,  AP,  AP,  IA,  IA,  IA,  IA,  IA,  IA,  // 220-229
    IA,  IA,  IA,  IA,  IA,  IA,  IA,  IA,  IA,  IA,  // 230-239
    IA,  IA,  IA,  IA,  IA,  IA,  IA,  IA,  IA,  IA,  // 240-249
    IA,  IA,  IA,  IA,  IA,  IA,                      // 250-255
];

/// IANA IPv6 Global Unicast Address Assignments to RIRs: (prefix as u128, prefix length, RIR).
/// `2002::/16` (6to4) is handled separately; `2001::/23` (IETF protocols) is not public scope.
const IPV6_RIR: [(u128, u8, RirRegion); 34] = [
    (0x2001_0200 << 96, 23, RirRegion::Apnic),
    (0x2001_0400 << 96, 23, RirRegion::Arin),
    (0x2001_0600 << 96, 23, RirRegion::RipeNcc),
    (0x2001_0800 << 96, 22, RirRegion::RipeNcc),
    (0x2001_0c00 << 96, 23, RirRegion::Apnic),
    (0x2001_0e00 << 96, 23, RirRegion::Apnic),
    (0x2001_1200 << 96, 23, RirRegion::Lacnic),
    (0x2001_1400 << 96, 22, RirRegion::RipeNcc),
    (0x2001_1800 << 96, 23, RirRegion::Arin),
    (0x2001_1a00 << 96, 23, RirRegion::RipeNcc),
    (0x2001_1c00 << 96, 22, RirRegion::RipeNcc),
    (0x2001_2000 << 96, 19, RirRegion::RipeNcc),
    (0x2001_4000 << 96, 23, RirRegion::RipeNcc),
    (0x2001_4200 << 96, 23, RirRegion::Afrinic),
    (0x2001_4400 << 96, 23, RirRegion::Apnic),
    (0x2001_4600 << 96, 23, RirRegion::RipeNcc),
    (0x2001_4800 << 96, 23, RirRegion::Arin),
    (0x2001_4a00 << 96, 23, RirRegion::RipeNcc),
    (0x2001_4c00 << 96, 23, RirRegion::RipeNcc),
    (0x2001_5000 << 96, 20, RirRegion::RipeNcc),
    (0x2001_8000 << 96, 19, RirRegion::Apnic),
    (0x2001_a000 << 96, 20, RirRegion::Apnic),
    (0x2001_b000 << 96, 20, RirRegion::Apnic),
    (0x2003 << 112, 18, RirRegion::RipeNcc),
    (0x2400 << 112, 12, RirRegion::Apnic),
    (0x2410 << 112, 12, RirRegion::Apnic),
    (0x2600 << 112, 12, RirRegion::Arin),
    (0x2610 << 112, 23, RirRegion::Arin),
    (0x2620 << 112, 23, RirRegion::Arin),
    (0x2630 << 112, 12, RirRegion::Arin),
    (0x2800 << 112, 12, RirRegion::Lacnic),
    (0x2a00 << 112, 12, RirRegion::RipeNcc),
    (0x2a10 << 112, 12, RirRegion::RipeNcc),
    (0x2c00 << 112, 12, RirRegion::Afrinic),
];

fn slot_v4(ip: Ipv4Addr) -> Slot {
    let first = ip.octets().first().copied().unwrap_or(0);
    IPV4_SLASH8.get(usize::from(first)).copied().unwrap_or(Slot::Iana)
}

fn rir_v6(ip: Ipv6Addr) -> RirRegion {
    let bits = u128::from(ip);
    // 6to4: the region of the embedded IPv4 address.
    if bits >> 112 == 0x2002 {
        let v4 = Ipv4Addr::from(((bits >> 80) & 0xffff_ffff) as u32);
        return match (builtin_scope(IpAddr::V4(v4)), slot_v4(v4)) {
            (IpScope::Public, Slot::Rir(r)) => r,
            (IpScope::Public, Slot::Legacy(_)) => RirRegion::Legacy,
            _ => RirRegion::Reserved,
        };
    }
    IPV6_RIR
        .iter()
        .find(|(net, len, _)| {
            let m = if *len == 0 { 0 } else { u128::MAX << (128 - u32::from(*len)) };
            bits & m == *net & m
        })
        .map(|(_, _, r)| *r)
        .unwrap_or(RirRegion::Reserved)
}

/// The RIR region of a public address; `None` for every scope other than [`IpScope::Public`]
/// (loopback, LAN, CGNAT, documentation, multicast, reserved, …). IPv4-mapped IPv6 addresses are
/// unwrapped first. Site networks are not consulted: a site's own public block keeps its region.
pub fn classify_rir(ip: IpAddr) -> Option<RirRegion> {
    let ip = unmap(ip);
    if builtin_scope(ip) != IpScope::Public {
        return None;
    }
    Some(match ip {
        IpAddr::V4(v4) => match slot_v4(v4) {
            Slot::Rir(r) => r,
            Slot::Legacy(_) => RirRegion::Legacy,
            Slot::Iana => RirRegion::Reserved,
        },
        IpAddr::V6(v6) => rir_v6(v6),
    })
}

/// For a public address in legacy IPv4 space, the RIR whose whois serves it today; `None`
/// otherwise.
pub fn legacy_administrator(ip: IpAddr) -> Option<RirRegion> {
    let ip = unmap(ip);
    if builtin_scope(ip) != IpScope::Public {
        return None;
    }
    match ip {
        IpAddr::V4(v4) => match slot_v4(v4) {
            Slot::Legacy(r) => Some(r),
            _ => None,
        },
        IpAddr::V6(_) => None,
    }
}
