//! Tests for `ip_intel`. Addresses are built from integers; documentation ranges (RFC 5737,
//! RFC 3849) and documentation AS numbers (RFC 5398) stand in for real networks.

use super::mmdb::{MAX_DB_BYTES, MAX_DEPTH, MAX_ITEMS, MmdbError, MmdbReader};
use super::testing::{Builder, W, encode};
use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

#[allow(clippy::too_many_arguments)]
fn v6(a: u16, b: u16, c: u16, d: u16, e: u16, f: u16, g: u16, h: u16) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(a, b, c, d, e, f, g, h))
}

fn mapped(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V6(Ipv4Addr::new(a, b, c, d).to_ipv6_mapped())
}

// ---------------------------------------------------------------------------------- scope

#[test]
fn ipv4_scopes() {
    let cases = [
        (v4(0, 0, 0, 0), IpScope::Unspecified),
        (v4(0, 1, 2, 3), IpScope::Reserved),
        (v4(127, 0, 0, 1), IpScope::Loopback),
        (v4(127, 9, 9, 9), IpScope::Loopback),
        (v4(10, 1, 2, 3), IpScope::LanPrivate),
        (v4(172, 16, 0, 1), IpScope::LanPrivate),
        (v4(172, 31, 255, 254), IpScope::LanPrivate),
        (v4(172, 32, 0, 1), IpScope::Public),
        (v4(192, 168, 250, 1), IpScope::LanPrivate),
        (v4(100, 64, 0, 1), IpScope::SharedCgnat),
        (v4(100, 127, 255, 254), IpScope::SharedCgnat),
        (v4(100, 128, 0, 1), IpScope::Public),
        (v4(169, 254, 1, 1), IpScope::LinkLocal),
        (v4(224, 0, 0, 251), IpScope::Multicast),
        (v4(239, 255, 255, 250), IpScope::Multicast),
        (v4(255, 255, 255, 255), IpScope::Broadcast),
        (v4(240, 0, 0, 1), IpScope::Reserved),
        (v4(192, 0, 2, 10), IpScope::Documentation),
        (v4(198, 51, 100, 10), IpScope::Documentation),
        (v4(203, 0, 113, 10), IpScope::Documentation),
        (v4(198, 18, 0, 1), IpScope::Benchmarking),
        (v4(198, 19, 255, 1), IpScope::Benchmarking),
        (v4(198, 20, 0, 1), IpScope::Public),
        (v4(192, 0, 0, 9), IpScope::Reserved),
        (v4(192, 88, 99, 1), IpScope::Reserved),
        (v4(81, 2, 69, 160), IpScope::Public),
        (v4(41, 1, 1, 1), IpScope::Public),
    ];
    for (ip, want) in cases {
        assert_eq!(classify_scope(ip, &[]), want, "{ip}");
    }
}

#[test]
fn ipv6_scopes() {
    let cases = [
        (v6(0, 0, 0, 0, 0, 0, 0, 0), IpScope::Unspecified),
        (v6(0, 0, 0, 0, 0, 0, 0, 1), IpScope::Loopback),
        (v6(0xff02, 0, 0, 0, 0, 0, 0, 0xfb), IpScope::Multicast),
        (v6(0xfe80, 0, 0, 0, 1, 2, 3, 4), IpScope::LinkLocal),
        (v6(0xfd12, 0x3456, 0, 0, 0, 0, 0, 1), IpScope::UniqueLocal),
        (v6(0xfc00, 0, 0, 0, 0, 0, 0, 1), IpScope::UniqueLocal),
        (v6(0x2001, 0x0db8, 1, 0, 0, 0, 0, 1), IpScope::Documentation),
        (v6(0x3fff, 0x0fff, 0, 0, 0, 0, 0, 1), IpScope::Documentation),
        (v6(0x2001, 0x0002, 0, 0, 0, 0, 0, 1), IpScope::Benchmarking),
        (v6(0x2001, 0, 0x4136, 0, 0, 0, 0, 1), IpScope::Reserved),
        (v6(0x0064, 0xff9b, 0, 0, 0, 0, 0x0102, 0x0304), IpScope::Reserved),
        (v6(0xfec0, 0, 0, 0, 0, 0, 0, 1), IpScope::Reserved),
        (v6(0x2600, 0x1f00, 0, 0, 0, 0, 0, 1), IpScope::Public),
        (v6(0x2a00, 0x1450, 0, 0, 0, 0, 0, 1), IpScope::Public),
        (v6(0x2002, 0x0102, 0x0304, 0, 0, 0, 0, 1), IpScope::Public),
    ];
    for (ip, want) in cases {
        assert_eq!(classify_scope(ip, &[]), want, "{ip}");
    }
}

#[test]
fn ipv4_mapped_ipv6_is_unwrapped() {
    assert_eq!(classify_scope(mapped(10, 0, 0, 1), &[]), IpScope::LanPrivate);
    assert_eq!(classify_scope(mapped(127, 0, 0, 1), &[]), IpScope::Loopback);
    assert_eq!(classify_scope(mapped(100, 100, 1, 1), &[]), IpScope::SharedCgnat);
    assert_eq!(classify_scope(mapped(81, 2, 69, 160), &[]), IpScope::Public);
    assert_eq!(classify_scope(mapped(255, 255, 255, 255), &[]), IpScope::Broadcast);
    let site = [IpCidr::parse("192.0.2.0/24").unwrap()];
    assert_eq!(classify_scope(mapped(192, 0, 2, 9), &site), IpScope::SiteInside);
    assert_eq!(classify_rir(mapped(41, 0, 0, 1)), Some(RirRegion::Afrinic));
}

#[test]
fn site_inside_overrides_lan_and_public_but_not_loopback() {
    let site = [IpCidr::new(v4(10, 20, 0, 0), 16).unwrap(), IpCidr::parse("2001:db8:1::/48").unwrap()];
    assert_eq!(classify_scope(v4(10, 20, 3, 4), &site), IpScope::SiteInside);
    assert_eq!(classify_scope(v4(10, 21, 3, 4), &site), IpScope::LanPrivate);
    assert_eq!(classify_scope(v6(0x2001, 0xdb8, 1, 0, 0, 0, 0, 5), &site), IpScope::SiteInside);
    assert_eq!(classify_scope(v6(0x2001, 0xdb8, 2, 0, 0, 0, 0, 5), &site), IpScope::Documentation);
    let everything = [IpCidr::parse("0.0.0.0/0").unwrap(), IpCidr::parse("::/0").unwrap()];
    assert_eq!(classify_scope(v4(81, 2, 69, 160), &everything), IpScope::SiteInside);
    assert_eq!(classify_scope(v4(127, 0, 0, 1), &everything), IpScope::Loopback);
    assert_eq!(classify_scope(v4(0, 0, 0, 0), &everything), IpScope::Unspecified);
    assert_eq!(classify_scope(v4(224, 0, 0, 1), &everything), IpScope::Multicast);
    assert_eq!(classify_scope(v4(255, 255, 255, 255), &everything), IpScope::Broadcast);
    assert_eq!(classify_scope(v6(0, 0, 0, 0, 0, 0, 0, 1), &everything), IpScope::Loopback);
}

#[test]
fn scope_codes_labels_and_serde() {
    for s in IpScope::ALL {
        assert_eq!(IpScope::parse(s.code()), Some(s));
        assert!(!s.label().is_empty());
        assert_eq!(s.is_public(), s == IpScope::Public);
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(json, format!("\"{}\"", s.code()));
        assert_eq!(serde_json::from_str::<IpScope>(&json).unwrap(), s);
    }
    assert_eq!(IpScope::LanPrivate.label(), "LAN (RFC 1918)");
    assert_eq!(IpScope::SharedCgnat.label(), "Tailscale / CGNAT");
    assert_eq!(IpScope::SiteInside.label(), "Site inside");
    assert_eq!(crate::canonical(&IpScope::SharedCgnat).unwrap(), "\"shared_cgnat\"");
}

#[test]
fn cidr_parse_and_contains() {
    let c = IpCidr::parse("192.0.2.77/24").unwrap();
    assert_eq!(c.addr, v4(192, 0, 2, 0));
    assert_eq!(c.prefix_len, 24);
    assert_eq!(c.to_string(), "192.0.2.0/24");
    assert!(c.contains(v4(192, 0, 2, 255)));
    assert!(!c.contains(v4(192, 0, 3, 0)));
    assert!(c.contains(mapped(192, 0, 2, 1)));
    assert!(!c.contains(v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));

    let host = IpCidr::parse(" 198.51.100.7 ").unwrap();
    assert_eq!(host.prefix_len, 32);
    assert!(host.contains(v4(198, 51, 100, 7)));
    assert!(!host.contains(v4(198, 51, 100, 8)));

    let six = IpCidr::parse("2001:db8:abcd::1/48").unwrap();
    assert_eq!(six.to_string(), "2001:db8:abcd::/48");
    assert!(six.contains(v6(0x2001, 0xdb8, 0xabcd, 9, 0, 0, 0, 1)));
    assert!(!six.contains(v4(192, 0, 2, 1)));
    assert_eq!(IpCidr::parse("2001:db8::1").unwrap().prefix_len, 128);

    let any = IpCidr::parse("0.0.0.0/0").unwrap();
    assert!(any.contains(v4(203, 0, 113, 1)));
    assert!(!any.contains(v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));

    // IPv4-mapped networks become IPv4.
    let m = IpCidr::parse("::ffff:10.0.0.0/104").unwrap();
    assert_eq!(m, IpCidr::new(v4(10, 0, 0, 0), 8).unwrap());
    assert!(m.contains(v4(10, 200, 1, 1)));

    for bad in [
        "",
        "abc",
        "192.0.2.0/",
        "/8",
        "192.0.2.0/33",
        "192.0.2.0/+8",
        "192.0.2.0/-1",
        "2001:db8::/129",
        "192.0.2.0/8/8",
        "192.0.2.0/0008",
        &"1".repeat(100),
    ] {
        assert!(IpCidr::parse(bad).is_err(), "{bad:?}");
    }
    assert_eq!(IpCidr::parse("192.0.2.0/33").unwrap_err().code(), "cidr_bad_prefix");
    assert_eq!(IpCidr::parse("nope").unwrap_err().code(), "cidr_bad_address");
    assert!(IpCidr::new(v4(192, 0, 2, 0), 33).is_none());
    assert_eq!("192.0.2.0/24".parse::<IpCidr>().unwrap(), c);

    // A hand-made or deserialized value with an impossible prefix contains nothing.
    let odd = IpCidr { addr: v4(192, 0, 2, 0), prefix_len: 40 };
    assert!(!odd.contains(v4(192, 0, 2, 0)));
    let odd6: IpCidr = serde_json::from_str(r#"{"addr":"2001:db8::","prefix_len":200}"#).unwrap();
    assert!(!odd6.contains(v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0)));
    let rt: IpCidr = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
    assert_eq!(rt, c);
}

// ---------------------------------------------------------------------------------- RIR

#[test]
fn ipv4_rir_regions() {
    let cases = [
        (v4(1, 1, 1, 1), RirRegion::Apnic),
        (v4(14, 0, 0, 1), RirRegion::Apnic),
        (v4(223, 5, 5, 5), RirRegion::Apnic),
        (v4(2, 16, 0, 1), RirRegion::RipeNcc),
        (v4(81, 2, 69, 160), RirRegion::RipeNcc),
        (v4(185, 1, 1, 1), RirRegion::RipeNcc),
        (v4(23, 1, 1, 1), RirRegion::Arin),
        (v4(100, 1, 1, 1), RirRegion::Arin),
        (v4(199, 1, 1, 1), RirRegion::Arin),
        (v4(216, 1, 1, 1), RirRegion::Arin),
        (v4(41, 1, 1, 1), RirRegion::Afrinic),
        (v4(102, 1, 1, 1), RirRegion::Afrinic),
        (v4(197, 1, 1, 1), RirRegion::Afrinic),
        (v4(177, 1, 1, 1), RirRegion::Lacnic),
        (v4(200, 1, 1, 1), RirRegion::Lacnic),
        (v4(190, 1, 1, 1), RirRegion::Lacnic),
        (v4(8, 8, 4, 4), RirRegion::Legacy),
        (v4(17, 1, 1, 1), RirRegion::Legacy),
        (v4(198, 20, 0, 1), RirRegion::Legacy),
        (v4(214, 1, 1, 1), RirRegion::Legacy),
    ];
    for (ip, want) in cases {
        assert_eq!(classify_rir(ip), Some(want), "{ip}");
    }
    let legacy = [
        (v4(8, 8, 8, 8), RirRegion::Arin),
        (v4(25, 1, 1, 1), RirRegion::RipeNcc),
        (v4(53, 1, 1, 1), RirRegion::RipeNcc),
        (v4(43, 1, 1, 1), RirRegion::Apnic),
        (v4(133, 1, 1, 1), RirRegion::Apnic),
        (v4(154, 1, 1, 1), RirRegion::Afrinic),
        (v4(196, 1, 1, 1), RirRegion::Afrinic),
        (v4(191, 1, 1, 1), RirRegion::Lacnic),
        (v4(198, 20, 0, 1), RirRegion::Arin),
    ];
    for (ip, want) in legacy {
        assert_eq!(legacy_administrator(ip), Some(want), "{ip}");
    }
    assert_eq!(legacy_administrator(v4(1, 1, 1, 1)), None);
    assert_eq!(legacy_administrator(v4(10, 1, 1, 1)), None);
}

#[test]
fn rir_is_none_outside_public_scope() {
    for ip in [
        v4(10, 1, 1, 1),
        v4(172, 16, 1, 1),
        v4(192, 168, 250, 1),
        v4(100, 64, 1, 1),
        v4(127, 0, 0, 1),
        v4(169, 254, 1, 1),
        v4(192, 0, 2, 1),
        v4(198, 18, 0, 1),
        v4(224, 0, 0, 1),
        v4(240, 0, 0, 1),
        v4(255, 255, 255, 255),
        v4(0, 0, 0, 0),
        v6(0, 0, 0, 0, 0, 0, 0, 1),
        v6(0xfd00, 0, 0, 0, 0, 0, 0, 1),
        v6(0xfe80, 0, 0, 0, 0, 0, 0, 1),
        v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        mapped(192, 168, 0, 1),
    ] {
        assert_eq!(classify_rir(ip), None, "{ip}");
    }
}

#[test]
fn ipv6_rir_regions() {
    let cases = [
        (v6(0x2001, 0x0200, 0, 0, 0, 0, 0, 1), RirRegion::Apnic),
        (v6(0x2001, 0x0400, 0, 0, 0, 0, 0, 1), RirRegion::Arin),
        (v6(0x2001, 0x0600, 0, 0, 0, 0, 0, 1), RirRegion::RipeNcc),
        (v6(0x2001, 0x1200, 0, 0, 0, 0, 0, 1), RirRegion::Lacnic),
        (v6(0x2001, 0x4200, 0, 0, 0, 0, 0, 1), RirRegion::Afrinic),
        (v6(0x2001, 0x3fff, 0, 0, 0, 0, 0, 1), RirRegion::RipeNcc),
        (v6(0x2001, 0x8000, 0, 0, 0, 0, 0, 1), RirRegion::Apnic),
        (v6(0x2003, 0x00e0, 0, 0, 0, 0, 0, 1), RirRegion::RipeNcc),
        (v6(0x2400, 0xcb00, 0, 0, 0, 0, 0, 1), RirRegion::Apnic),
        (v6(0x2410, 0, 0, 0, 0, 0, 0, 1), RirRegion::Apnic),
        (v6(0x2600, 0x1f00, 0, 0, 0, 0, 0, 1), RirRegion::Arin),
        (v6(0x2620, 0x0001, 0, 0, 0, 0, 0, 1), RirRegion::Arin),
        (v6(0x2630, 0, 0, 0, 0, 0, 0, 1), RirRegion::Arin),
        (v6(0x2800, 0x3f0, 0, 0, 0, 0, 0, 1), RirRegion::Lacnic),
        (v6(0x2a00, 0x1450, 0, 0, 0, 0, 0, 1), RirRegion::RipeNcc),
        (v6(0x2a10, 0, 0, 0, 0, 0, 0, 1), RirRegion::RipeNcc),
        (v6(0x2c00, 0x0f00, 0, 0, 0, 0, 0, 1), RirRegion::Afrinic),
        // Global unicast that IANA has not given out.
        (v6(0x2d00, 0, 0, 0, 0, 0, 0, 1), RirRegion::Reserved),
        (v6(0x2001, 0x3c00, 0, 0, 0, 0, 0, 1), RirRegion::RipeNcc),
        (v6(0x2001, 0x5fff, 0, 0, 0, 0, 0, 1), RirRegion::RipeNcc),
        (v6(0x2001, 0x6000, 0, 0, 0, 0, 0, 1), RirRegion::Reserved),
        // 6to4 takes the region of the embedded IPv4 address.
        (v6(0x2002, 0x2901, 0x0101, 0, 0, 0, 0, 1), RirRegion::Afrinic),
        (v6(0x2002, 0x0808, 0x0808, 0, 0, 0, 0, 1), RirRegion::Legacy),
        (v6(0x2002, 0x0a00, 0x0001, 0, 0, 0, 0, 1), RirRegion::Reserved),
    ];
    for (ip, want) in cases {
        assert_eq!(classify_rir(ip), Some(want), "{ip}");
    }
}

#[test]
fn rir_codes_and_labels() {
    let want = [
        (RirRegion::Arin, "ARIN", "North America (ARIN)"),
        (RirRegion::RipeNcc, "RIPE", "Europe / Middle East (RIPE)"),
        (RirRegion::Apnic, "APNIC", "Asia-Pacific (APNIC)"),
        (RirRegion::Lacnic, "LACNIC", "Latin America (LACNIC)"),
        (RirRegion::Afrinic, "AFRINIC", "Africa (AFRINIC)"),
        (RirRegion::Legacy, "LEGACY", "Legacy (pre-RIR) space"),
    ];
    for (r, code, label) in want {
        assert_eq!(r.code(), code);
        assert_eq!(r.region_label(), label);
        assert_eq!(RirRegion::parse(code), Some(r));
        assert_eq!(RirRegion::parse(&code.to_ascii_lowercase()), Some(r));
    }
    assert_eq!(RirRegion::parse("RIPE NCC"), Some(RirRegion::RipeNcc));
    assert_eq!(RirRegion::parse("nope"), None);
    for r in RirRegion::ALL {
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<RirRegion>(&json).unwrap(), r);
    }
}

#[test]
fn every_slash8_is_classified_consistently() {
    // 35 IANA-held /8s (0, 10, 127, 224-239, 240-255) give no region; every other /8 gives one,
    // unless the probe address falls in a special range.
    let mut none = 0;
    for first in 0u8..=255 {
        let ip = v4(first, 200, 77, 77);
        match classify_rir(ip) {
            None => none += 1,
            Some(r) => assert_ne!(r, RirRegion::Reserved, "{first}"),
        }
    }
    assert_eq!(none, 35);
}

// ---------------------------------------------------------------------------------- ports

#[test]
fn port_labels() {
    assert_eq!(classify_port("tcp", 22).summary_label(), "22/tcp (ssh, admin)");
    assert_eq!(classify_port("tcp", 4444).summary_label(), "4444/tcp (metasploit-default, suspicious)");
    assert_eq!(classify_port("TCP", 5432).summary_label(), "5432/tcp (postgresql, database)");
    assert_eq!(classify_port("6", 6443).summary_label(), "6443/tcp (kubernetes-api, control_plane)");
    assert_eq!(classify_port("udp", 51820).summary_label(), "51820/udp (wireguard, common)");
    assert_eq!(classify_port("udp", 60000).summary_label(), "60000/udp (ephemeral, ephemeral)");
    assert_eq!(classify_port("tcp", 40000).summary_label(), "40000/tcp (unknown, unregistered)");
}

#[test]
fn port_classification() {
    let cases: &[(&str, u16, &str, PortRisk)] = &[
        ("tcp", 21, "ftp", PortRisk::Admin),
        ("tcp", 23, "telnet", PortRisk::Admin),
        ("tcp", 25, "smtp", PortRisk::Common),
        ("udp", 53, "dns", PortRisk::Common),
        ("tcp", 53, "dns", PortRisk::Common),
        ("udp", 67, "dhcp-server", PortRisk::ControlPlane),
        ("udp", 69, "tftp", PortRisk::ControlPlane),
        ("tcp", 80, "http", PortRisk::Common),
        ("tcp", 88, "kerberos", PortRisk::ControlPlane),
        ("udp", 123, "ntp", PortRisk::Common),
        ("tcp", 135, "msrpc", PortRisk::Admin),
        ("udp", 161, "snmp", PortRisk::ControlPlane),
        ("tcp", 179, "bgp", PortRisk::ControlPlane),
        ("tcp", 389, "ldap", PortRisk::ControlPlane),
        ("tcp", 443, "https", PortRisk::Common),
        ("udp", 443, "https", PortRisk::Common),
        ("tcp", 445, "smb", PortRisk::Admin),
        ("udp", 514, "syslog", PortRisk::Common),
        ("tcp", 514, "rsh", PortRisk::Admin),
        ("tcp", 636, "ldaps", PortRisk::ControlPlane),
        ("tcp", 853, "dns-over-tls", PortRisk::Common),
        ("tcp", 1080, "socks", PortRisk::Suspicious),
        ("udp", 1194, "openvpn", PortRisk::Common),
        ("tcp", 1337, "leet-backdoor", PortRisk::Suspicious),
        ("tcp", 1433, "mssql", PortRisk::Database),
        ("tcp", 1521, "oracle-db", PortRisk::Database),
        ("tcp", 2049, "nfs", PortRisk::Admin),
        ("tcp", 2375, "docker-api", PortRisk::ControlPlane),
        ("tcp", 2376, "docker-api-tls", PortRisk::ControlPlane),
        ("tcp", 3306, "mysql", PortRisk::Database),
        ("tcp", 3389, "rdp", PortRisk::Admin),
        ("udp", 5060, "sip", PortRisk::Common),
        ("udp", 5353, "mdns", PortRisk::Common),
        ("tcp", 5555, "android-adb", PortRisk::Suspicious),
        ("tcp", 5900, "vnc", PortRisk::Admin),
        ("tcp", 5985, "winrm-http", PortRisk::Admin),
        ("tcp", 5986, "winrm-https", PortRisk::Admin),
        ("tcp", 6379, "redis", PortRisk::Database),
        ("tcp", 6667, "irc", PortRisk::Suspicious),
        ("tcp", 6697, "ircs", PortRisk::Common),
        ("tcp", 8006, "proxmox-ve", PortRisk::ControlPlane),
        ("tcp", 8080, "http-proxy-alt", PortRisk::Common),
        ("tcp", 8443, "https-alt", PortRisk::Common),
        ("tcp", 9001, "tor-orport", PortRisk::Suspicious),
        ("tcp", 9050, "tor-socks", PortRisk::Suspicious),
        ("tcp", 9090, "prometheus", PortRisk::Common),
        ("tcp", 9200, "elasticsearch", PortRisk::Database),
        ("tcp", 10250, "kubelet", PortRisk::ControlPlane),
        ("udp", 11211, "memcached", PortRisk::Database),
        ("tcp", 27017, "mongodb", PortRisk::Database),
        ("tcp", 31337, "back-orifice", PortRisk::Suspicious),
        ("udp", 41641, "tailscale", PortRisk::Common),
        ("tcp", 50050, "cobalt-strike", PortRisk::Suspicious),
        ("tcp", 0, "reserved-port-0", PortRisk::Suspicious),
        ("sctp", 22, "ssh", PortRisk::Admin),
    ];
    for (proto, port, service, risk) in cases {
        let p = classify_port(proto, *port);
        assert_eq!((p.service, p.risk), (*service, *risk), "{proto}/{port}");
        assert_eq!(p.port, *port);
        assert!(!p.category.is_empty());
    }
    // A UDP-only row does not answer for TCP, and the other way round.
    assert_eq!(classify_port("tcp", 41641).risk, PortRisk::Unregistered);
    assert_eq!(classify_port("tcp", 51820).risk, PortRisk::Ephemeral);
    assert_eq!(classify_port("udp", 22).risk, PortRisk::Unregistered);
    assert_eq!(classify_port("udp", 65535).risk, PortRisk::Ephemeral);
    assert_eq!(classify_port("udp", 49152).risk, PortRisk::Ephemeral);
    assert_eq!(classify_port("udp", 49151).risk, PortRisk::Unregistered);
    // A transport without ports has no service.
    let icmp = classify_port("icmp", 22);
    assert_eq!((icmp.proto, icmp.service, icmp.risk), ("other", "unknown", PortRisk::Unregistered));
    assert_eq!(classify_port(" Udp ", 53).proto, "udp");
    assert_eq!(classify_port("17", 53).proto, "udp");
    assert!(PortRisk::Database.is_sensitive());
    assert!(!PortRisk::Ephemeral.is_sensitive());
}

#[test]
fn port_table_is_sound() {
    let mut distinct = std::collections::BTreeSet::new();
    for port in 0..=u16::MAX {
        for proto in ["tcp", "udp"] {
            let p = classify_port(proto, port);
            if !matches!(p.risk, PortRisk::Ephemeral | PortRisk::Unregistered) {
                distinct.insert(port);
                assert!(
                    p.service.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                    "{}",
                    p.service
                );
                assert!(p.category.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
            }
        }
    }
    assert!(distinct.len() >= 60, "only {} ports", distinct.len());
    assert!(ports::table_len() >= distinct.len());
}

#[test]
fn port_intel_deserialize_recomputes_from_table() {
    let p = classify_port("tcp", 3389);
    let json = serde_json::to_string(&p).unwrap();
    assert_eq!(json, r#"{"proto":"tcp","port":3389,"service":"rdp","category":"remote-desktop","risk":"admin"}"#);
    assert_eq!(serde_json::from_str::<PortIntel>(&json).unwrap(), p);
    // Stored text that disagrees with the table is ignored.
    let forged = r#"{"proto":"tcp","port":3389,"service":"<script>","category":"x","risk":"common"}"#;
    assert_eq!(serde_json::from_str::<PortIntel>(forged).unwrap(), p);
    assert!(serde_json::from_str::<PortIntel>(r#"{"proto":"tcp","port":70000}"#).is_err());
}

// ---------------------------------------------------------------------------------- text

#[test]
fn sanitize_text_strips_controls_and_bounds_length() {
    assert_eq!(sanitize_text("  São   Paulo \n", 80).as_deref(), Some("São Paulo"));
    assert_eq!(sanitize_text("Evil\u{7}\u{202E}City\u{200B}\u{1b}[31m", 80).as_deref(), Some("EvilCity[31m"));
    assert_eq!(sanitize_text("\u{0}\u{1}\t\n ", 80), None);
    assert_eq!(sanitize_text(&"x".repeat(500), 80).unwrap().chars().count(), 80);
    assert_eq!(sanitize_text(&"é".repeat(500), 80).unwrap().chars().count(), 80);
    assert_eq!(sanitize_text("abc def", 4).as_deref(), Some("abc"));
    assert_eq!(sanitize_text("\u{E000}ok", 4).as_deref(), Some("ok"));
}

// ---------------------------------------------------------------------------------- MMDB fixtures

/// Public test networks (made-up numbers in allocated space, built from integers).
fn net_city() -> IpAddr {
    v4(81, 2, 69, 0)
}
fn net_shared_country() -> IpAddr {
    v4(41, 77, 0, 0)
}
fn net_registered_only() -> IpAddr {
    v4(177, 66, 0, 0)
}
fn net_hostile_text() -> IpAddr {
    v4(23, 45, 67, 0)
}
fn net_v6() -> IpAddr {
    v6(0x2a00, 0x1234, 0, 0, 0, 0, 0, 0)
}

fn names(en: &'static str) -> W {
    W::Map(vec![("de", W::Str(en)), ("en", W::Str(en)), ("fr", W::Str(en))])
}

/// A City database (`GeoLite2-City` layout) with five networks.
fn city_db(record_size: u16) -> Vec<u8> {
    let mut b = Builder::new(6, record_size, "GeoLite2-City");
    let shared_country =
        b.add(&W::Map(vec![("geoname_id", W::U32(49518)), ("iso_code", W::Str("RW")), ("names", names("Rwanda"))]));
    let full = b.add(&W::Map(vec![
        ("city", W::Map(vec![("geoname_id", W::U32(4887398)), ("names", names("Chicago"))])),
        ("continent", W::Map(vec![("code", W::Str("NA")), ("names", names("North America"))])),
        ("country", W::Map(vec![("iso_code", W::Str("US")), ("names", names("United States"))])),
        (
            "location",
            W::Map(vec![
                ("accuracy_radius", W::U16(20)),
                ("latitude", W::Double(41.8781)),
                ("longitude", W::Double(-87.6298)),
                ("time_zone", W::Str("America/Chicago")),
            ]),
        ),
        ("postal", W::Map(vec![("code", W::Str("60601"))])),
        ("registered_country", W::Map(vec![("iso_code", W::Str("US")), ("names", names("United States"))])),
        ("subdivisions", W::Array(vec![W::Map(vec![("iso_code", W::Str("IL")), ("names", names("Illinois"))])])),
        ("traits", W::Map(vec![("is_anycast", W::Bool(false))])),
    ]));
    // Members by pointer (country map, a key and a string), as real databases share them.
    let key_country = b.add(&W::Str("country"));
    let kigali = b.add(&W::Str("Kigali"));
    // A map whose first key is a pointer and whose value is a 32-bit pointer, encoded by hand.
    let pointed_keys = b.add(&W::Raw({
        let mut v = Vec::new();
        encode(&mut v, &W::Map(vec![]));
        v[0] = (7 << 5) | 3; // a map of three members
        encode(&mut v, &W::Ptr(key_country));
        encode(&mut v, &W::Ptr32(shared_country));
        encode(&mut v, &W::Str("city"));
        encode(&mut v, &W::Map(vec![("names", W::Map(vec![("en", W::Ptr(kigali))]))]));
        encode(&mut v, &W::Str("location"));
        encode(&mut v, &W::Map(vec![("latitude", W::Float(-1.5)), ("longitude", W::Float(30.25))]));
        v
    }));
    let registered_only = b.add(&W::Map(vec![(
        "registered_country",
        W::Map(vec![("iso_code", W::Str("br")), ("names", names("Brazil"))]),
    )]));
    let hostile = b.add(&W::Map(vec![
        ("city", W::Map(vec![("names", W::Map(vec![("en", W::Str("Evil\u{7}\u{202E}City\n\u{1b}[2J"))]))])),
        (
            "country",
            W::Map(vec![
                ("iso_code", W::Str("U\u{0}")),
                ("names", W::Map(vec![("en", W::Str("Freedonia\u{200B}Land"))])),
            ]),
        ),
        ("location", W::Map(vec![("latitude", W::Double(f64::NAN)), ("longitude", W::Double(500.0))])),
        ("subdivisions", W::Array(vec![W::Map(vec![("iso_code", W::Str("ZZ"))])])),
    ]));
    let v6_rec = b.add(&W::Map(vec![
        ("country", W::Map(vec![("iso_code", W::Str("DE")), ("names", names("Germany"))])),
        ("city", W::Map(vec![("names", W::Map(vec![("en", W::Str(Box::leak("A".repeat(300).into_boxed_str())))]))])),
    ]));
    b.insert(net_city(), 24, full);
    b.insert(net_shared_country(), 16, pointed_keys);
    b.insert(net_registered_only(), 16, registered_only);
    b.insert(net_hostile_text(), 24, hostile);
    b.insert(net_v6(), 32, v6_rec);
    b.build()
}

/// An ASN database (`GeoLite2-ASN` layout).
fn asn_db(ip_version: u16, record_size: u16) -> Vec<u8> {
    let mut b = Builder::new(ip_version, record_size, "GeoLite2-ASN");
    let a = b.add(&W::Map(vec![
        ("autonomous_system_number", W::U32(64500)),
        ("autonomous_system_organization", W::Str("Example Transit LLC")),
    ]));
    let c = b.add(&W::Map(vec![
        ("autonomous_system_number", W::U32(64501)),
        ("autonomous_system_organization", W::Str("\u{202E}Bad\u{7}Org")),
    ]));
    let zero = b.add(&W::Map(vec![("autonomous_system_number", W::U32(0))]));
    b.insert(net_city(), 24, a);
    b.insert(net_shared_country(), 16, c);
    b.insert(net_registered_only(), 16, zero);
    if ip_version == 6 {
        b.insert(net_v6(), 32, a);
    }
    b.build()
}

fn inside(net: IpAddr, last: u8) -> IpAddr {
    match net {
        IpAddr::V4(n) => {
            let o = n.octets();
            v4(o[0], o[1], o[2], last)
        }
        IpAddr::V6(n) => {
            let s = n.segments();
            v6(s[0], s[1], 7, 0, 0, 0, 0, u16::from(last))
        }
    }
}

#[test]
fn mmdb_city_lookup_end_to_end_all_record_sizes() {
    for rs in [24u16, 28, 32] {
        let r = MmdbReader::from_bytes(city_db(rs)).unwrap();
        let info = r.metadata();
        assert_eq!(info.record_size, rs);
        assert_eq!(info.ip_version, 6);
        assert_eq!(info.database_type, "GeoLite2-City");
        assert_eq!(info.build_epoch, 1_765_000_000);
        assert_eq!(info.binary_format_major_version, 2);
        assert_eq!(info.size_bytes, r.len_bytes() as u64);

        let g = r.lookup_geo(inside(net_city(), 9)).unwrap();
        assert_eq!(g.country_iso.as_deref(), Some("US"));
        assert_eq!(g.country_name.as_deref(), Some("United States"));
        assert_eq!(g.region.as_deref(), Some("Illinois"));
        assert_eq!(g.city.as_deref(), Some("Chicago"));
        assert_eq!(g.latitude, Some(41.8781));
        assert_eq!(g.longitude, Some(-87.6298));
        assert_eq!(g.place_label().as_deref(), Some("US, Chicago, Illinois"));
        // IPv4-mapped IPv6 finds the same record.
        let IpAddr::V4(c) = inside(net_city(), 9) else { unreachable!() };
        assert_eq!(r.lookup_geo(IpAddr::V6(c.to_ipv6_mapped())), Some(g));

        // Pointers: a pointer key, a 32-bit pointer to a shared map, a pointer string.
        let p = r.lookup_geo(inside(net_shared_country(), 1)).unwrap();
        assert_eq!(p.country_iso.as_deref(), Some("RW"));
        assert_eq!(p.country_name.as_deref(), Some("Rwanda"));
        assert_eq!(p.city.as_deref(), Some("Kigali"));
        assert_eq!(p.region, None);
        assert_eq!((p.latitude, p.longitude), (Some(-1.5), Some(30.25)));

        // Registered country stands in for a missing country; the code is upper-cased.
        let reg = r.lookup_geo(inside(net_registered_only(), 1)).unwrap();
        assert_eq!(reg.country_iso.as_deref(), Some("BR"));
        assert_eq!(reg.country_name.as_deref(), Some("Brazil"));
        assert_eq!((reg.latitude, reg.longitude), (None, None));

        // Hostile text is cleaned; a bad code and impossible coordinates are dropped.
        let h = r.lookup_geo(inside(net_hostile_text(), 1)).unwrap();
        assert_eq!(h.city.as_deref(), Some("EvilCity [2J"));
        assert_eq!(h.country_iso, None);
        assert_eq!(h.country_name.as_deref(), Some("FreedoniaLand"));
        assert_eq!(h.region.as_deref(), Some("ZZ"));
        assert_eq!((h.latitude, h.longitude), (None, None));

        // IPv6 network; the long city is cut to 80 characters.
        let six = r.lookup_geo(inside(net_v6(), 1)).unwrap();
        assert_eq!(six.country_iso.as_deref(), Some("DE"));
        assert_eq!(six.city.unwrap().chars().count(), MAX_GEO_TEXT);

        // Not in the database.
        assert_eq!(r.lookup_geo(v4(81, 2, 70, 1)), None);
        assert_eq!(r.lookup_geo(v6(0x2a01, 0, 0, 0, 0, 0, 0, 1)), None);
        assert_eq!(r.try_lookup_geo(v4(81, 2, 70, 1)), Ok(None));
        let (plen, _) = r.lookup_value(inside(net_city(), 1)).unwrap().unwrap();
        assert_eq!(plen, 24);
    }
}

#[test]
fn mmdb_asn_lookup_end_to_end() {
    for (ipv, rs) in [(4u16, 24u16), (6, 28), (6, 32), (4, 32)] {
        let r = MmdbReader::from_bytes(asn_db(ipv, rs)).unwrap();
        assert_eq!(r.metadata().database_type, "GeoLite2-ASN");
        let a = r.lookup_asn(inside(net_city(), 200)).unwrap();
        assert_eq!(a, AsnInfo { asn: 64500, org: Some("Example Transit LLC".into()) });
        assert_eq!(a.label(), "AS64500 Example Transit LLC");
        let b = r.lookup_asn(inside(net_shared_country(), 3)).unwrap();
        assert_eq!(b.org.as_deref(), Some("BadOrg"));
        // AS0 is not an answer.
        assert_eq!(r.lookup_asn(inside(net_registered_only(), 3)), None);
        // An ASN database has no location.
        assert_eq!(r.lookup_geo(inside(net_city(), 1)), None);
        if ipv == 4 {
            assert_eq!(r.lookup_asn(inside(net_v6(), 1)), None);
        } else {
            assert_eq!(r.lookup_asn(inside(net_v6(), 1)).map(|a| a.asn), Some(64500));
        }
    }
}

#[test]
fn ipinfo_lite_layout_is_read() {
    let rec = MmdbValue::Map(vec![
        ("asn".into(), MmdbValue::Str("AS64502".into())),
        ("as_name".into(), MmdbValue::Str("Example Hosting".into())),
        ("country_code".into(), MmdbValue::Str("nl".into())),
        ("country".into(), MmdbValue::Str("Netherlands".into())),
    ]);
    let g = mmdb::geo_from_record(&rec).unwrap();
    assert_eq!((g.country_iso.as_deref(), g.country_name.as_deref()), (Some("NL"), Some("Netherlands")));
    let a = mmdb::asn_from_record(&rec).unwrap();
    assert_eq!(a, AsnInfo { asn: 64502, org: Some("Example Hosting".into()) });
    for bad in ["AS", "ASx1", "AS99999999999", "", "AS0"] {
        let rec = MmdbValue::Map(vec![("asn".into(), MmdbValue::Str(bad.into()))]);
        assert_eq!(mmdb::asn_from_record(&rec), None, "{bad}");
    }
    assert_eq!(mmdb::geo_from_record(&MmdbValue::Map(vec![])), None);
    assert_eq!(mmdb::geo_from_record(&MmdbValue::Str("x".into())), None);
}

#[test]
fn mmdb_from_shared_and_slice_share_behaviour() {
    let bytes = city_db(28);
    let shared: Arc<[u8]> = Arc::from(bytes.clone());
    let a = MmdbReader::from_shared(Arc::clone(&shared)).unwrap();
    let b = MmdbReader::from_slice(&bytes).unwrap();
    let ip = inside(net_city(), 5);
    assert_eq!(a.lookup_geo(ip), b.lookup_geo(ip));
    assert_eq!(a.metadata(), b.metadata());
    let c = a.clone();
    assert_eq!(c.lookup_geo(ip), a.lookup_geo(ip));
    assert!(format!("{a:?}").contains("GeoLite2-City"));
}

// ---------------------------------------------------------------------------------- resolver

#[test]
fn resolver_with_databases() {
    let city = MmdbReader::from_bytes(city_db(24)).unwrap();
    let asn = MmdbReader::from_bytes(asn_db(6, 24)).unwrap();
    let site = vec![IpCidr::new(v4(10, 20, 0, 0), 16).unwrap()];
    let r = IpIntelResolver::new(site, Some(city), Some(asn));
    assert_eq!(r.geo_info().unwrap().database_type, "GeoLite2-City");
    assert_eq!(r.asn_info().unwrap().database_type, "GeoLite2-ASN");
    assert!(r.fallback_country_info().is_none());

    let i = r.resolve(inside(net_city(), 9));
    assert_eq!(i.scope, IpScope::Public);
    assert_eq!(i.rir, Some(RirRegion::RipeNcc));
    assert_eq!(i.location_label(), "US, Chicago, Illinois · AS64500 Example Transit LLC");
    assert_eq!(i.compact_label(), "US/Chicago AS64500");

    let six = r.resolve(inside(net_v6(), 1));
    assert_eq!(six.rir, Some(RirRegion::RipeNcc));
    assert!(six.location_label().starts_with("DE, AAAA"));

    // In no database: the built-in region stands in.
    let none = r.resolve(v4(200, 1, 2, 3));
    assert_eq!(none.geo, None);
    assert_eq!(none.location_label(), "Public · Latin America (LACNIC)");
    assert_eq!(none.compact_label(), "LACNIC");

    // Local scopes never reach a database.
    assert_eq!(r.resolve(v4(10, 20, 1, 1)).location_label(), "Site inside");
    assert_eq!(r.resolve(v4(10, 30, 1, 1)).location_label(), "LAN (RFC 1918)");
    assert_eq!(r.resolve(v4(100, 101, 1, 1)).location_label(), "Tailscale / CGNAT");
    let lan = r.resolve(v4(192, 168, 250, 1));
    assert_eq!((lan.rir, lan.geo.as_ref(), lan.asn.as_ref()), (None, None, None));
    assert_eq!(lan.compact_label(), "lan_private");

    // Serde round trip of the whole answer.
    let json = serde_json::to_string(&i).unwrap();
    assert_eq!(serde_json::from_str::<IpIntel>(&json).unwrap(), i);
    let v = crate::to_value(&i).unwrap();
    assert_eq!(crate::from_value::<IpIntel>(v).unwrap(), i);
}

#[test]
fn resolver_builtin_only_labels() {
    let r = IpIntelResolver::builtin_only();
    assert!(r.site_nets().is_empty());
    let cases = [
        (v4(23, 1, 2, 3), "Public · North America (ARIN)", "ARIN"),
        (v4(81, 2, 69, 160), "Public · Europe / Middle East (RIPE)", "RIPE"),
        (v4(1, 2, 3, 4), "Public · Asia-Pacific (APNIC)", "APNIC"),
        (v4(177, 1, 2, 3), "Public · Latin America (LACNIC)", "LACNIC"),
        (v4(41, 1, 2, 3), "Public · Africa (AFRINIC)", "AFRINIC"),
        (v4(8, 8, 8, 8), "Public · North America (ARIN, legacy)", "LEGACY/ARIN"),
        (v4(25, 1, 1, 1), "Public · Europe / Middle East (RIPE, legacy)", "LEGACY/RIPE"),
        (v6(0x2d00, 0, 0, 0, 0, 0, 0, 1), "Public · Unallocated (IANA reserve)", "RESERVED"),
        (v4(127, 0, 0, 1), "Loopback", "loopback"),
        (v4(192, 0, 2, 1), "Documentation range", "documentation"),
        (v6(0xfd00, 0, 0, 0, 0, 0, 0, 1), "Unique local (IPv6 ULA)", "unique_local"),
        (mapped(172, 16, 5, 5), "LAN (RFC 1918)", "lan_private"),
    ];
    for (ip, label, compact) in cases {
        let i = r.resolve(ip);
        assert_eq!(i.location_label(), label, "{ip}");
        assert_eq!(i.compact_label(), compact, "{ip}");
    }
    let legacy = r.resolve(v4(8, 8, 8, 8));
    assert_eq!((legacy.rir, legacy.rir_administrator), (Some(RirRegion::Legacy), Some(RirRegion::Arin)));
    // An answer stored before `rir_administrator` existed still reads.
    let old = r#"{"ip":"203.0.113.5","scope":"documentation","rir":null,"geo":null,"asn":null}"#;
    assert_eq!(serde_json::from_str::<IpIntel>(old).unwrap().rir_administrator, None);
}

#[test]
fn resolver_asn_only_and_fallback_country() {
    let asn = MmdbReader::from_bytes(asn_db(4, 24)).unwrap();
    let r = IpIntelResolver::new(vec![], None, Some(asn));
    let i = r.resolve(inside(net_city(), 1));
    assert_eq!(i.location_label(), "Public · Europe / Middle East (RIPE) · AS64500 Example Transit LLC");
    assert_eq!(i.compact_label(), "RIPE AS64500");

    // City database without the network, Country database with it.
    let mut cb = Builder::new(6, 24, "GeoLite2-City");
    let rec = cb.add(&W::Map(vec![("city", W::Map(vec![("names", W::Map(vec![("en", W::Str("Lagos"))]))]))]));
    cb.insert(v4(105, 1, 0, 0), 16, rec);
    let mut kb = Builder::new(6, 24, "GeoLite2-Country");
    let c1 = kb.add(&W::Map(vec![("country", W::Map(vec![("iso_code", W::Str("NG")), ("names", names("Nigeria"))]))]));
    let c2 =
        kb.add(&W::Map(vec![("country", W::Map(vec![("iso_code", W::Str("ZA")), ("names", names("South Africa"))]))]));
    kb.insert(v4(105, 1, 0, 0), 16, c1);
    kb.insert(v4(105, 2, 0, 0), 16, c2);
    let r = IpIntelResolver::new(vec![], Some(MmdbReader::from_bytes(cb.build()).unwrap()), None)
        .with_fallback_country_mmdb(MmdbReader::from_bytes(kb.build()).unwrap());
    assert_eq!(r.fallback_country_info().unwrap().database_type, "GeoLite2-Country");
    // City has the record but no country: the country is filled in.
    let merged = r.resolve(v4(105, 1, 2, 3));
    assert_eq!(merged.location_label(), "NG, Lagos");
    assert_eq!(merged.compact_label(), "NG/Lagos");
    // City has nothing: the country database answers alone.
    let only_country = r.resolve(v4(105, 2, 2, 3));
    assert_eq!(only_country.location_label(), "ZA");
    assert_eq!(only_country.geo.unwrap().country_name.as_deref(), Some("South Africa"));
}

// ---------------------------------------------------------------------------------- hostile input

/// A database with one network mapped to `raw` record bytes.
fn db_with_record(raw: Vec<u8>) -> MmdbReader {
    let mut b = Builder::new(4, 24, "Hostile");
    let at = b.add(&W::Raw(raw));
    b.insert(v4(81, 0, 0, 0), 8, at);
    MmdbReader::from_bytes(b.build()).unwrap()
}

fn rec_err(raw: Vec<u8>) -> MmdbError {
    db_with_record(raw).try_lookup_geo(v4(81, 1, 1, 1)).unwrap_err()
}

#[test]
fn hostile_records_are_refused_without_panic() {
    // A map whose value points back at the map itself: ends at the depth limit.
    let mut looping = Vec::new();
    encode(&mut looping, &W::Map(vec![("country", W::Ptr(0))]));
    assert_eq!(rec_err(looping.clone()), MmdbError::TooDeep);
    assert_eq!(db_with_record(looping).lookup_geo(v4(81, 1, 1, 1)), None);

    // A pointer to a pointer: the map's value points at offset 11, which holds another pointer.
    let mut pp = Vec::new();
    encode(&mut pp, &W::Map(vec![("country", W::Ptr(11))]));
    assert_eq!(pp.len(), 11);
    encode(&mut pp, &W::Ptr(0));
    assert_eq!(rec_err(pp), MmdbError::BadPointer);

    // A pointer past the end of the data section.
    let mut far = Vec::new();
    encode(&mut far, &W::Map(vec![("country", W::Ptr32(0x7fff_ffff))]));
    assert_eq!(rec_err(far), MmdbError::BadPointer);

    // Nesting deeper than MAX_DEPTH.
    let mut deep = W::Str("x");
    for _ in 0..=MAX_DEPTH {
        deep = W::Array(vec![deep]);
    }
    let mut raw = Vec::new();
    encode(&mut raw, &deep);
    assert_eq!(rec_err(raw), MmdbError::TooDeep);

    // A map claiming more than MAX_ITEMS members.
    let mut big = Vec::new();
    encode(&mut big, &W::Array((0..=MAX_ITEMS).map(|_| W::Bool(true)).collect()));
    assert_eq!(rec_err(big), MmdbError::TooBig);

    // A map whose members run off the end.
    assert_eq!(rec_err(vec![(7 << 5) | 20, (2 << 5) | 1, b'a']), MmdbError::Truncated);
    // Bad UTF-8.
    assert_eq!(rec_err(vec![(2 << 5) | 2, 0xff, 0xfe]), MmdbError::BadUtf8);
    // A map key that is not a string.
    let mut badkey = vec![(7 << 5) | 1];
    encode(&mut badkey, &W::U32(7));
    encode(&mut badkey, &W::U32(7));
    assert_eq!(rec_err(badkey), MmdbError::BadKey);
    // Extended types 12 (data cache) and 13 (end marker), and an extended type past 15.
    assert_eq!(rec_err(vec![0, 5]), MmdbError::BadType);
    assert_eq!(rec_err(vec![0, 6]), MmdbError::BadType);
    assert_eq!(rec_err(vec![0, 9]), MmdbError::BadType);
    assert_eq!(rec_err(vec![0, 0]), MmdbError::BadType);
    // Sizes that do not fit their type.
    assert_eq!(rec_err(vec![(3 << 5) | 4, 0, 0, 0, 0]), MmdbError::BadSize);
    assert_eq!(rec_err(vec![(5 << 5) | 3, 1, 2, 3]), MmdbError::BadSize);
    assert_eq!(rec_err(vec![2, 7, 1, 2]), MmdbError::BadSize);
    // One string over the per-decode payload budget (size 65_821 + ...).
    let mut huge = vec![(2 << 5) | 31, 0, 0, 1];
    huge.extend(std::iter::repeat_n(b'a', 70_000));
    assert_eq!(rec_err(huge), MmdbError::TooManyValues);
}

#[test]
fn hostile_databases_are_refused_without_panic() {
    assert_eq!(MmdbReader::from_bytes(vec![0u8; MAX_DB_BYTES + 1]).unwrap_err(), MmdbError::TooLarge);
    assert_eq!(MmdbReader::from_bytes(Vec::new()).unwrap_err(), MmdbError::NoMetadata);
    assert_eq!(MmdbReader::from_bytes(vec![0u8; 4096]).unwrap_err(), MmdbError::NoMetadata);

    let b = Builder::new(6, 24, "GeoLite2-City");
    let meta_with = |key: &'static str, val: W| {
        let W::Map(mut members) = b.metadata() else { unreachable!() };
        for m in &mut members {
            if m.0 == key {
                m.1 = val.clone();
            }
        }
        W::Map(members)
    };
    let cases = [
        (meta_with("record_size", W::U16(20)), "mmdb_metadata_record_size"),
        (meta_with("ip_version", W::U16(5)), "mmdb_metadata_ip_version"),
        (meta_with("node_count", W::U32(0)), "mmdb_metadata_node_count"),
        (meta_with("binary_format_major_version", W::U16(3)), "mmdb_unsupported_version"),
        (meta_with("database_type", W::Str("\u{7}\u{1}")), "mmdb_metadata_database_type"),
        (meta_with("node_count", W::U32(1_000_000)), "mmdb_bad_tree"),
        (W::Str("not a map"), "mmdb_metadata_not_a_map"),
    ];
    for (meta, code) in cases {
        let err = MmdbReader::from_bytes(b.build_with_metadata(&meta)).unwrap_err();
        assert_eq!(err.code(), code);
    }
    // A non-zero separator.
    let mut bytes = b.build();
    let tree = b.tree_bytes().len();
    bytes[tree + 3] = 1;
    assert_eq!(MmdbReader::from_bytes(bytes).unwrap_err(), MmdbError::BadTree);

    // A tree whose node points back at itself: the walk ends when the address runs out.
    let mut lb = Builder::new(4, 24, "Loop");
    let rec = lb.add(&W::Map(vec![]));
    lb.insert(v4(81, 0, 0, 0), 8, rec);
    let mut bytes = lb.build();
    bytes[..6].copy_from_slice(&[0, 0, 0, 0, 0, 0]);
    let r = MmdbReader::from_bytes(bytes).unwrap();
    assert_eq!(r.find(v4(81, 1, 1, 1)).unwrap_err(), MmdbError::BadTree);
    assert_eq!(r.lookup_geo(v4(81, 1, 1, 1)), None);
    assert_eq!(r.lookup_asn(v4(81, 1, 1, 1)), None);
}

/// xorshift64*: a fixed, reproducible stream for the fuzz loops.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn probe(r: &MmdbReader) {
    let ips = [
        inside(net_city(), 1),
        inside(net_shared_country(), 1),
        inside(net_registered_only(), 1),
        inside(net_hostile_text(), 1),
        inside(net_v6(), 1),
        v4(200, 1, 1, 1),
        v6(0x2600, 0, 0, 0, 0, 0, 0, 1),
    ];
    let resolver = IpIntelResolver::new(vec![], Some(r.clone()), Some(r.clone()));
    for ip in ips {
        let _ = r.lookup_geo(ip);
        let _ = r.lookup_asn(ip);
        let _ = r.lookup_value(ip);
        let i = resolver.resolve(ip);
        let _ = (i.location_label(), i.compact_label());
        if let Some(g) = &i.geo {
            for s in [&g.country_name, &g.region, &g.city].into_iter().flatten() {
                assert!(s.chars().count() <= MAX_GEO_TEXT);
                assert!(!s.chars().any(char::is_control));
            }
        }
    }
}

#[test]
fn fuzz_truncations_never_panic() {
    for bytes in [city_db(24), city_db(28), asn_db(4, 32)] {
        for len in 0..bytes.len() {
            if let Ok(r) = MmdbReader::from_slice(&bytes[..len]) {
                probe(&r);
            }
        }
    }
}

#[test]
fn fuzz_mutations_never_panic() {
    let mut rng = Rng(0x5eed_1234_abcd_0001);
    for (round, base) in [city_db(24), city_db(28), city_db(32), asn_db(6, 28)].into_iter().enumerate() {
        let mut opened = 0;
        for _ in 0..1_500 {
            let mut bytes = base.clone();
            for _ in 0..1 + rng.below(8) {
                let i = rng.below(bytes.len());
                bytes[i] = match rng.below(4) {
                    0 => 0,
                    1 => 0xff,
                    2 => bytes[i] ^ (1 << rng.below(8)),
                    _ => rng.next() as u8,
                };
            }
            if let Ok(r) = MmdbReader::from_bytes(bytes) {
                opened += 1;
                probe(&r);
            }
        }
        assert!(opened > 100, "round {round}: mutations rarely opened ({opened})");
    }
}

#[test]
fn fuzz_random_records_never_panic() {
    let mut rng = Rng(0x0dd5_eed0_77aa_4242);
    for _ in 0..3_000 {
        let len = 1 + rng.below(64);
        let raw: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let r = db_with_record(raw);
        let _ = r.try_lookup_geo(v4(81, 1, 1, 1));
        let _ = r.try_lookup_asn(v4(81, 1, 1, 1));
    }
    // Random garbage ending in a marker and random metadata.
    for _ in 0..1_000 {
        let mut bytes: Vec<u8> = (0..rng.below(512)).map(|_| rng.next() as u8).collect();
        bytes.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
        bytes.extend((0..rng.below(64)).map(|_| rng.next() as u8));
        if let Ok(r) = MmdbReader::from_bytes(bytes) {
            probe(&r);
        }
    }
}
