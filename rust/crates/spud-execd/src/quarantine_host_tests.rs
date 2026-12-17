//! Tests for the universal quarantine planner. Documentation addresses only (RFC 5737,
//! RFC 3849), `.example.test` names and locally administered MACs.
use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn v6(s: &str) -> IpAddr {
    IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
}

fn base() -> QuarantineTarget {
    QuarantineTarget {
        lease_id: "lease-0001".into(),
        host_id: "web01.example.test".into(),
        target_ip: Some(v4(198, 51, 100, 20)),
        target_mac: Some("02:00:5e:00:53:01".into()),
        proxmox_vmid: Some(4242),
        proxmox_node: Some("pve-a".into()),
        lease_secs: 1800,
        manager_ip: v4(192, 0, 2, 10),
        manager_allowed_ports: vec![8443, 1514],
        protected_ips: vec![v4(192, 0, 2, 1), v4(192, 0, 2, 53), v4(203, 0, 113, 5)],
        protected_vmids: vec![100, 101],
        reason_code: "positive_attack_persistence".into(),
    }
}

fn base_v6() -> QuarantineTarget {
    QuarantineTarget {
        target_ip: Some(v6("2001:db8::20")),
        manager_ip: v6("2001:db8::10"),
        protected_ips: vec![v6("2001:db8::1")],
        ..base()
    }
}

fn with(f: impl FnOnce(&mut QuarantineTarget)) -> QuarantineTarget {
    let mut t = base();
    f(&mut t);
    t
}

type Builder = (&'static str, fn(&QuarantineTarget) -> Result<(), &'static str>);

/// Every builder, reduced to pass/fail.
fn all_builders() -> Vec<Builder> {
    vec![
        ("nft_forward", |t| build_nft_quarantine_script(t, NftPlacement::GatewayForward).map(drop)),
        ("nft_host", |t| build_nft_quarantine_script(t, NftPlacement::HostLocal).map(drop)),
        ("nft_release", |t| build_nft_release_script(t).map(drop)),
        ("pve_fw", |t| build_pve_quarantine_plan(t, None, "net0").map(drop)),
        ("pve_vlan", |t| {
            build_pve_quarantine_plan_with_nic(t, Some(666), "net0", Some("virtio=02:00:5e:00:53:01,bridge=vmbr0,firewall=1"))
                .map(drop)
        }),
        ("unifi", |t| build_unifi_spec("default", t, DriverAction::Quarantine).map(drop)),
        ("opnsense", |t| build_opnsense_spec("SpudQuarantine", t, DriverAction::Quarantine).map(drop)),
        ("pfsense", |t| build_pfsense_spec("SpudQuarantine", t, DriverAction::Status).map(drop)),
        ("pfsense_change", |t| build_pfsense_change_spec(7, t, DriverAction::Quarantine).map(drop)),
        ("mikrotik", |t| build_mikrotik_spec("spud-quarantine", t, DriverAction::Quarantine).map(drop)),
        ("mikrotik_release", |t| build_mikrotik_release_spec(t, "*1A").map(drop)),
        ("openwrt", |t| build_openwrt_spec(t, DriverAction::Quarantine).map(drop)),
        ("webhook", |t| build_webhook_spec(t, DriverAction::Quarantine).map(drop)),
    ]
}

fn parse_canonical(body: &str) -> Value {
    let v = spud_proto::strict::parse(body.as_bytes(), &spud_proto::strict::Limits::default()).unwrap();
    assert_eq!(canonical::to_string(&v), body, "body is not canonical JSON");
    v
}

// --- the lease -------------------------------------------------------------------------------

#[test]
fn base_targets_validate_and_every_builder_accepts_them() {
    base().validate().unwrap();
    base_v6().validate().unwrap();
    for (name, build) in all_builders() {
        build(&base()).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn forbidden_target_addresses_are_refused_by_every_builder() {
    let cases: Vec<(IpAddr, &str)> = vec![
        (v4(127, 0, 0, 1), "target_ip_loopback"),
        (v6("::1"), "target_ip_loopback"),
        (v4(0, 0, 0, 0), "target_ip_unspecified"),
        (v4(0, 1, 2, 3), "target_ip_unspecified"),
        (v6("::"), "target_ip_unspecified"),
        (v4(224, 0, 0, 1), "target_ip_multicast"),
        (v4(239, 255, 255, 250), "target_ip_multicast"),
        (v6("ff02::1"), "target_ip_multicast"),
        (v4(255, 255, 255, 255), "target_ip_broadcast"),
        (v4(169, 254, 10, 1), "target_ip_link_local"),
        (v6("fe80::1"), "target_ip_link_local"),
        (v4(192, 0, 2, 10), "target_ip_is_manager"),
        (v6("::ffff:192.0.2.10"), "target_ip_is_manager"),
        (v4(192, 0, 2, 1), "target_ip_protected"),
        (v4(192, 0, 2, 53), "target_ip_protected"),
        (v4(203, 0, 113, 5), "target_ip_protected"),
        (v6("::ffff:203.0.113.5"), "target_ip_protected"),
        (v6("::ffff:127.0.0.1"), "target_ip_loopback"),
    ];
    for (ip, code) in cases {
        let t = with(|t| t.target_ip = Some(ip));
        assert_eq!(t.validate(), Err(code), "{ip}");
        for (name, build) in all_builders() {
            assert_eq!(build(&t), Err(code), "{name} {ip}");
        }
    }
    // A protected IPv6 address, and a manager given as a mapped address.
    let t = QuarantineTarget { target_ip: Some(v6("2001:db8::1")), ..base_v6() };
    assert_eq!(t.validate(), Err("target_ip_protected"));
    let t = with(|t| t.manager_ip = v6("::ffff:198.51.100.20"));
    assert_eq!(t.validate(), Err("target_ip_is_manager"));
}

#[test]
fn protected_and_out_of_range_vmids_are_refused_by_every_builder() {
    for (vmid, code) in [(101, "proxmox_vmid_protected"), (100, "proxmox_vmid_protected"), (99, "proxmox_vmid_out_of_range"), (0, "proxmox_vmid_out_of_range"), (1_000_000_000, "proxmox_vmid_out_of_range")] {
        let t = with(|t| t.proxmox_vmid = Some(vmid));
        for (name, build) in all_builders() {
            assert_eq!(build(&t), Err(code), "{name} {vmid}");
        }
    }
    let t = with(|t| {
        t.proxmox_vmid = Some(MAX_VMID);
        t.protected_vmids.clear();
    });
    t.validate().unwrap();
}

#[test]
fn bad_macs_are_refused() {
    let mcast4 = ["01:00:", "5e:00:00:01"].concat();
    let mcast6 = ["33:33:", "00:00:00:01"].concat();
    for (mac, code) in [
        ("ff:ff:ff:ff:ff:ff", "target_mac_broadcast"),
        ("00:00:00:00:00:00", "target_mac_zero"),
        (mcast4.as_str(), "target_mac_multicast"),
        (mcast6.as_str(), "target_mac_multicast"),
        ("02:00:5E:00:53:01", "target_mac_not_canonical"),
        ("02-00-5e-00-53-01", "target_mac_invalid"),
        ("02:00:5e:00:53", "target_mac_invalid"),
        ("02:00:5e:00:53:0g", "target_mac_invalid"),
        ("02:00:5e:00:53:01 ", "target_mac_invalid"),
        ("", "target_mac_invalid"),
    ] {
        assert_eq!(with(|t| t.target_mac = Some(mac.into())).validate(), Err(code), "{mac:?}");
    }
}

#[test]
fn every_other_field_is_checked() {
    let cases: Vec<(QuarantineTarget, &str)> = vec![
        (with(|t| t.lease_id = "abc".into()), "lease_id_invalid"),
        (with(|t| t.lease_id = "-abcd".into()), "lease_id_invalid"),
        (with(|t| t.lease_id = "Lease-1".into()), "lease_id_invalid"),
        (with(|t| t.lease_id = "lease/../x".into()), "lease_id_invalid"),
        (with(|t| t.lease_id = "a".repeat(65)), "lease_id_invalid"),
        (with(|t| t.host_id = "Web01.example.test".into()), "host_id_invalid"),
        (with(|t| t.host_id = "web01..example.test".into()), "host_id_invalid"),
        (with(|t| t.host_id = "web01.example.test;".into()), "host_id_invalid"),
        (with(|t| t.host_id = "-web01".into()), "host_id_invalid"),
        (with(|t| t.host_id = String::new()), "host_id_invalid"),
        (with(|t| t.reason_code = "x".into()), "reason_code_invalid"),
        (with(|t| t.reason_code = "bad reason".into()), "reason_code_invalid"),
        (with(|t| t.lease_secs = 59), "lease_secs_out_of_range"),
        (with(|t| t.lease_secs = 3601), "lease_secs_out_of_range"),
        (with(|t| t.manager_allowed_ports.clear()), "manager_ports_empty"),
        (with(|t| t.manager_allowed_ports = (1..=9).collect()), "manager_ports_too_many"),
        (with(|t| t.manager_allowed_ports = vec![8443, 0]), "manager_port_zero"),
        (with(|t| t.manager_allowed_ports = vec![8443, 8443]), "manager_ports_duplicate"),
        (with(|t| t.manager_ip = v4(0, 0, 0, 0)), "manager_ip_invalid"),
        (with(|t| t.manager_ip = v4(255, 255, 255, 255)), "manager_ip_invalid"),
        (with(|t| t.manager_ip = v6("ff02::1")), "manager_ip_invalid"),
        (with(|t| t.proxmox_node = Some("pve_a".into())), "proxmox_node_invalid"),
        (with(|t| t.proxmox_node = Some("-pve".into())), "proxmox_node_invalid"),
        (with(|t| t.proxmox_node = Some(String::new())), "proxmox_node_invalid"),
        (with(|t| t.protected_ips = vec![v4(192, 0, 2, 1); MAX_PROTECTED_IPS + 1]), "protected_ips_too_many"),
        (with(|t| t.protected_vmids = vec![100; MAX_PROTECTED_VMIDS + 1]), "protected_vmids_too_many"),
        (
            with(|t| {
                t.target_ip = None;
                t.target_mac = None;
                t.proxmox_vmid = None;
            }),
            "target_selector_missing",
        ),
    ];
    for (t, code) in cases {
        assert_eq!(t.validate(), Err(code), "{t:?}");
    }
    with(|t| t.lease_secs = 60).validate().unwrap();
    with(|t| t.lease_secs = 3600).validate().unwrap();
    with(|t| t.manager_allowed_ports = (1..=8).collect()).validate().unwrap();
}

// --- nftables --------------------------------------------------------------------------------

fn line_of(script: &str, needle: &str) -> usize {
    script.lines().position(|l| l == needle).unwrap_or_else(|| panic!("missing line {needle:?} in\n{script}"))
}

#[test]
fn nft_forward_script_has_escape_hatch_before_drops_and_a_kernel_timeout() {
    let s = build_nft_quarantine_script(&base(), NftPlacement::GatewayForward).unwrap();
    let t = "inet spud_quarantine";
    line_of(&s, &format!("add table {t}"));
    line_of(&s, &format!("add set {t} quarantined_v4 {{ type ipv4_addr; flags timeout; }}"));
    line_of(&s, &format!("add set {t} quarantined_v6 {{ type ipv6_addr; flags timeout; }}"));
    line_of(&s, &format!("add chain {t} forward {{ type filter hook forward priority filter - 5; policy accept; }}"));
    let flush = line_of(&s, &format!("flush chain {t} forward"));
    let hatch_out = line_of(&s, &format!("add rule {t} forward ip daddr 192.0.2.10 tcp dport {{ 1514, 8443 }} accept"));
    let hatch_in_ack = line_of(
        &s,
        &format!("add rule {t} forward ip saddr 192.0.2.10 tcp sport {{ 1514, 8443 }} tcp flags & (syn|ack) == ack accept"),
    );
    let hatch_in_est = line_of(&s, &format!("add rule {t} forward ip saddr 192.0.2.10 ct state established,related accept"));
    let hatch_in_new = line_of(&s, &format!("add rule {t} forward ip saddr 192.0.2.10 tcp dport {{ 1514, 8443 }} accept"));
    let hatch_out_ack = line_of(
        &s,
        &format!("add rule {t} forward ip daddr 192.0.2.10 tcp sport {{ 1514, 8443 }} tcp flags & (syn|ack) == ack accept"),
    );
    let hatch_out_est = line_of(&s, &format!("add rule {t} forward ip daddr 192.0.2.10 ct state established,related accept"));
    let first_drop = s.lines().position(|l| l.ends_with(" drop")).unwrap();
    assert!(
        flush < hatch_out
            && hatch_out < hatch_in_ack
            && hatch_in_ack < hatch_in_est
            && hatch_in_est < hatch_in_new
            && hatch_in_new < hatch_out_ack
            && hatch_out_ack < hatch_out_est
            && hatch_out_est < first_drop
    );
    for l in [
        "ip saddr @quarantined_v4 drop",
        "ip daddr @quarantined_v4 drop",
        "ip6 saddr @quarantined_v6 drop",
        "ip6 daddr @quarantined_v6 drop",
    ] {
        line_of(&s, &format!("add rule {t} forward {l}"));
    }
    let element = line_of(&s, &format!("add element {t} quarantined_v4 {{ 198.51.100.20 timeout 1800s }}"));
    assert_eq!(element, s.lines().count() - 1, "the element comes last");
    assert!(!s.contains("input") && !s.contains("output"));
    assert!(!s.contains("delete") && !s.contains("flush ruleset") && !s.contains("flush table"));
    assert_eq!(s, build_nft_quarantine_script(&base(), NftPlacement::GatewayForward).unwrap(), "deterministic");
}

#[test]
fn nft_host_local_script_keeps_loopback_and_bidirectional_manager_hatch_in_both_chains() {
    let s = build_nft_quarantine_script(&base(), NftPlacement::HostLocal).unwrap();
    let t = "inet spud_quarantine";
    assert!(!s.contains("forward"));
    // Input chain: inbound new manager repair-door/release + non-SYN ACK & stateful replies to outbound uplink.
    line_of(&s, &format!("add chain {t} input {{ type filter hook input priority filter - 5; policy accept; }}"));
    let in_flush = line_of(&s, &format!("flush chain {t} input"));
    let in_lo = line_of(&s, &format!("add rule {t} input iifname \"lo\" accept"));
    let in_hatch = line_of(&s, &format!("add rule {t} input ip saddr 192.0.2.10 tcp dport {{ 1514, 8443 }} accept"));
    let in_ack = line_of(
        &s,
        &format!("add rule {t} input ip saddr 192.0.2.10 tcp sport {{ 1514, 8443 }} tcp flags & (syn|ack) == ack accept"),
    );
    let in_est = line_of(&s, &format!("add rule {t} input ip saddr 192.0.2.10 ct state established,related accept"));
    let in_ndp = line_of(
        &s,
        &format!("add rule {t} input ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert }} icmpv6 code 0 accept"),
    );
    let in_drop = line_of(&s, &format!("add rule {t} input ip saddr @quarantined_v4 drop"));
    assert!(in_flush < in_lo && in_lo < in_hatch && in_hatch < in_ack && in_ack < in_est && in_est < in_ndp && in_ndp < in_drop, "input");
    assert!(!s.contains(&format!("add rule {t} input ip daddr 192.0.2.10")), "no dead daddr rule in input");

    // Output chain: outbound sensor uplink + non-SYN ACK & stateful replies + userspace skuid drop before kernel-only NS/NA.
    line_of(&s, &format!("add chain {t} output {{ type filter hook output priority filter - 5; policy accept; }}"));
    let out_flush = line_of(&s, &format!("flush chain {t} output"));
    let out_lo = line_of(&s, &format!("add rule {t} output oifname \"lo\" accept"));
    let out_hatch = line_of(&s, &format!("add rule {t} output ip daddr 192.0.2.10 tcp dport {{ 1514, 8443 }} accept"));
    let out_ack = line_of(
        &s,
        &format!("add rule {t} output ip daddr 192.0.2.10 tcp sport {{ 1514, 8443 }} tcp flags & (syn|ack) == ack accept"),
    );
    let out_est = line_of(&s, &format!("add rule {t} output ip daddr 192.0.2.10 ct state established,related accept"));
    let out_skuid_drop = line_of(
        &s,
        &format!("add rule {t} output ip6 saddr @quarantined_v6 meta skuid 0-4294967294 drop"),
    );
    let out_ndp = line_of(
        &s,
        &format!("add rule {t} output ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} icmpv6 code 0 accept"),
    );
    let out_drop = line_of(&s, &format!("add rule {t} output ip saddr @quarantined_v4 drop"));
    assert!(
        out_flush < out_lo
            && out_lo < out_hatch
            && out_hatch < out_ack
            && out_ack < out_est
            && out_est < out_skuid_drop
            && out_skuid_drop < out_ndp
            && out_ndp < out_drop,
        "output"
    );
    assert!(!s.contains(&format!("add rule {t} output ip saddr 192.0.2.10")), "no dead saddr rule in output");
    assert!(!s.lines().any(|l| l.starts_with(&format!("add rule {t} output ")) && l.contains("nd-router-advert")), "quarantined host must never emit RAs");

    line_of(&s, &format!("add element {t} quarantined_v4 {{ 198.51.100.20 timeout 1800s }}"));
    assert_eq!(s, build_nft_quarantine_script(&base(), NftPlacement::HostLocal).unwrap(), "deterministic");
}

#[test]
fn nft_ipv6_target_and_manager() {
    let s = build_nft_quarantine_script(&base_v6(), NftPlacement::GatewayForward).unwrap();
    let t = "inet spud_quarantine";
    let hatch_out = line_of(&s, &format!("add rule {t} forward ip6 daddr 2001:db8::10 tcp dport {{ 1514, 8443 }} accept"));
    let ack_in = line_of(
        &s,
        &format!("add rule {t} forward ip6 saddr 2001:db8::10 tcp sport {{ 1514, 8443 }} tcp flags & (syn|ack) == ack accept"),
    );
    let est_in = line_of(&s, &format!("add rule {t} forward ip6 saddr 2001:db8::10 ct state established,related accept"));
    let hatch_in = line_of(&s, &format!("add rule {t} forward ip6 saddr 2001:db8::10 tcp dport {{ 1514, 8443 }} accept"));
    let ack_out = line_of(
        &s,
        &format!("add rule {t} forward ip6 daddr 2001:db8::10 tcp sport {{ 1514, 8443 }} tcp flags & (syn|ack) == ack accept"),
    );
    let est_out = line_of(&s, &format!("add rule {t} forward ip6 daddr 2001:db8::10 ct state established,related accept"));
    let drop = line_of(&s, &format!("add rule {t} forward ip6 saddr @quarantined_v6 drop"));
    assert!(
        hatch_out < ack_in
            && ack_in < est_in
            && est_in < hatch_in
            && hatch_in < ack_out
            && ack_out < est_out
            && est_out < drop
    );
    assert!(!s.contains("icmpv6"), "GatewayForward must never forward on-link NDP");
    line_of(&s, &format!("add element {t} quarantined_v6 {{ 2001:db8::20 timeout 1800s }}"));
    // HostLocal IPv6 also uses directional input/output rules + RFC 4861 NDP (kernel-only outbound) before drops.
    let s_host = build_nft_quarantine_script(&base_v6(), NftPlacement::HostLocal).unwrap();
    let in_hatch = line_of(&s_host, &format!("add rule {t} input ip6 saddr 2001:db8::10 tcp dport {{ 1514, 8443 }} accept"));
    let in_ack = line_of(
        &s_host,
        &format!("add rule {t} input ip6 saddr 2001:db8::10 tcp sport {{ 1514, 8443 }} tcp flags & (syn|ack) == ack accept"),
    );
    let in_est = line_of(&s_host, &format!("add rule {t} input ip6 saddr 2001:db8::10 ct state established,related accept"));
    let in_ndp = line_of(
        &s_host,
        &format!("add rule {t} input ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert }} icmpv6 code 0 accept"),
    );
    let in_drop = line_of(&s_host, &format!("add rule {t} input ip6 saddr @quarantined_v6 drop"));
    assert!(in_hatch < in_ack && in_ack < in_est && in_est < in_ndp && in_ndp < in_drop);
    assert!(!s_host.contains(&format!("add rule {t} input ip6 daddr 2001:db8::10")));
    let out_hatch = line_of(&s_host, &format!("add rule {t} output ip6 daddr 2001:db8::10 tcp dport {{ 1514, 8443 }} accept"));
    let out_ack = line_of(
        &s_host,
        &format!("add rule {t} output ip6 daddr 2001:db8::10 tcp sport {{ 1514, 8443 }} tcp flags & (syn|ack) == ack accept"),
    );
    let out_est = line_of(&s_host, &format!("add rule {t} output ip6 daddr 2001:db8::10 ct state established,related accept"));
    let out_skuid_drop = line_of(
        &s_host,
        &format!("add rule {t} output ip6 saddr @quarantined_v6 meta skuid 0-4294967294 drop"),
    );
    let out_ndp = line_of(
        &s_host,
        &format!("add rule {t} output ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} icmpv6 code 0 accept"),
    );
    let out_drop = line_of(&s_host, &format!("add rule {t} output ip6 saddr @quarantined_v6 drop"));
    assert!(out_hatch < out_ack && out_ack < out_est && out_est < out_skuid_drop && out_skuid_drop < out_ndp && out_ndp < out_drop);
    assert!(!s_host.contains(&format!("add rule {t} output ip6 saddr 2001:db8::10")));
    assert!(!s_host.lines().any(|l| l.starts_with(&format!("add rule {t} output ")) && l.contains("nd-router-advert")));
    // A mapped IPv4 target goes into the IPv4 set.
    let mapped = with(|t| t.target_ip = Some(v6("::ffff:198.51.100.21")));
    let s = build_nft_quarantine_script(&mapped, NftPlacement::GatewayForward).unwrap();
    line_of(&s, &format!("add element {t} quarantined_v4 {{ 198.51.100.21 timeout 1800s }}"));
}

#[test]
fn nft_release_scripts() {
    let t = "inet spud_quarantine";
    let s = build_nft_release_script(&base()).unwrap();
    let add = line_of(&s, &format!("add element {t} quarantined_v4 {{ 198.51.100.20 }}"));
    let del = line_of(&s, &format!("delete element {t} quarantined_v4 {{ 198.51.100.20 }}"));
    assert!(add < del && del == s.lines().count() - 1);
    assert!(!s.contains("chain") && !s.contains("rule") && !s.contains("timeout 1") && !s.contains("flush"));
    let s = build_nft_release_script(&base_v6()).unwrap();
    line_of(&s, &format!("delete element {t} quarantined_v6 {{ 2001:db8::20 }}"));
}

#[test]
fn nft_needs_an_address() {
    let t = with(|t| t.target_ip = None);
    assert_eq!(build_nft_quarantine_script(&t, NftPlacement::GatewayForward), Err("target_ip_missing"));
    assert_eq!(build_nft_quarantine_script(&t, NftPlacement::HostLocal), Err("target_ip_missing"));
    assert_eq!(build_nft_release_script(&t), Err("target_ip_missing"));
}

// --- Proxmox VE ------------------------------------------------------------------------------

const NIC: &str = "virtio=02:00:5E:00:53:01,bridge=vmbr0,firewall=1";

#[test]
fn pve_firewall_plan_drops_both_ways_and_keeps_the_manager() {
    let plan = build_pve_quarantine_plan(&base(), None, "net0").unwrap();
    let fw = plan.firewall_rules_content.as_deref().unwrap();
    let options = fw.find("[OPTIONS]").unwrap();
    let rules = fw.find("[RULES]").unwrap();
    assert!(options < rules);
    for l in ["enable: 1", "policy_in: DROP", "policy_out: DROP"] {
        line_of(fw, l);
    }
    let out_a = line_of(fw, "OUT ACCEPT -i net0 -dest 192.0.2.10 -p tcp -dport 1514");
    let out_b = line_of(fw, "OUT ACCEPT -i net0 -dest 192.0.2.10 -p tcp -dport 8443");
    let inn = line_of(fw, "IN ACCEPT -i net0 -source 192.0.2.10 -p tcp");
    assert!(out_a < out_b && out_b < inn);
    assert!(fw.lines().filter(|l| l.contains("ACCEPT")).count() == 3);
    assert!(!fw.contains("198.51.100.20"), "the plan never names a different address to allow");
    let compile = SafeArgv { program: "/usr/sbin/pve-firewall".into(), args: vec!["compile".into()] };
    assert_eq!(plan.apply_steps, vec![compile.clone()]);
    assert_eq!(plan.release_steps, vec![compile]);
    assert_eq!(pve_guest_firewall_path(4242), "/etc/pve/firewall/4242.fw");
    // With the NIC: accepted when it has firewall=1, refused when not.
    build_pve_quarantine_plan_with_nic(&base(), None, "net0", Some(NIC)).unwrap();
    assert_eq!(
        build_pve_quarantine_plan_with_nic(&base(), None, "net0", Some("virtio=02:00:5e:00:53:01,bridge=vmbr0")),
        Err("pve_nic_firewall_off")
    );
    // An IPv6 manager.
    let plan = build_pve_quarantine_plan(&base_v6(), None, "net3").unwrap();
    line_of(plan.firewall_rules_content.as_deref().unwrap(), "OUT ACCEPT -i net3 -dest 2001:db8::10 -p tcp -dport 8443");
}

#[test]
fn pve_vlan_plan_retags_and_restores_the_original_value() {
    let plan = build_pve_quarantine_plan_with_nic(&base(), Some(666), "net1", Some(NIC)).unwrap();
    assert_eq!(plan.firewall_rules_content, None);
    let argv = |v: &str| SafeArgv {
        program: "/usr/sbin/qm".into(),
        args: vec!["set".into(), "4242".into(), "--net1".into(), v.into()],
    };
    assert_eq!(plan.apply_steps, vec![argv("virtio=02:00:5E:00:53:01,bridge=vmbr0,firewall=1,tag=666")]);
    assert_eq!(plan.release_steps, vec![argv(NIC)]);
    // An existing tag is replaced in place, and restored on release.
    let tagged = "virtio=02:00:5e:00:53:01,bridge=vmbr0,tag=20,firewall=1";
    let plan = build_pve_quarantine_plan_with_nic(&base(), Some(666), "net1", Some(tagged)).unwrap();
    assert_eq!(plan.apply_steps, vec![argv("virtio=02:00:5e:00:53:01,bridge=vmbr0,tag=666,firewall=1")]);
    assert_eq!(plan.release_steps, vec![argv(tagged)]);
    // Legacy macaddr= form.
    build_pve_quarantine_plan_with_nic(&base(), Some(666), "net1", Some("model=virtio,macaddr=02:00:5e:00:53:01,bridge=vmbr0"))
        .unwrap();
}

#[test]
fn pve_refusals() {
    let t = base();
    assert_eq!(build_pve_quarantine_plan(&t, Some(666), "net0"), Err("pve_vlan_needs_current_nic"));
    for nic in ["net8", "eth0", "net", "net0;", "net00", "", "NET0", "net0 "] {
        assert_eq!(build_pve_quarantine_plan(&t, None, nic), Err("pve_nic_invalid"), "{nic:?}");
    }
    for tag in [0, 1, 4095, u16::MAX] {
        assert_eq!(build_pve_quarantine_plan_with_nic(&t, Some(tag), "net0", Some(NIC)), Err("quarantine_vlan_out_of_range"));
    }
    build_pve_quarantine_plan_with_nic(&t, Some(2), "net0", Some(NIC)).unwrap();
    build_pve_quarantine_plan_with_nic(&t, Some(4094), "net0", Some(NIC)).unwrap();
    let nic_cases = [
        ("virtio=02:00:5e:00:53:01,bridge=vmbr0,trunks=10;20", "pve_nic_has_trunks"),
        ("virtio=02:00:5e:00:53:01,bridge=vmbr0,tag=666", "pve_nic_already_on_quarantine_vlan"),
        ("virtio=02:00:5e:00:53:99,bridge=vmbr0", "pve_nic_mac_mismatch"),
        ("virtio=02:00:5e:00:53:01", "pve_nic_no_bridge"),
        ("virtio=02:00:5e:00:53:01,bridge=vmbr0 --delete net0", "pve_nic_value_invalid"),
        ("virtio=02:00:5e:00:53:01,bridge=vmbr0,bridge=vmbr1", "pve_nic_value_invalid"),
        ("virtio=02:00:5e:00:53:01,bridge=$(reboot)", "pve_nic_value_invalid"),
        ("virtio=02:00:5e:00:53:01,,bridge=vmbr0", "pve_nic_value_invalid"),
        ("", "pve_nic_value_invalid"),
    ];
    for (nic, code) in nic_cases {
        assert_eq!(build_pve_quarantine_plan_with_nic(&t, Some(666), "net0", Some(nic)), Err(code), "{nic:?}");
    }
    assert_eq!(build_pve_quarantine_plan(&with(|t| t.proxmox_vmid = None), None, "net0"), Err("proxmox_vmid_missing"));
    assert_eq!(build_pve_quarantine_plan(&with(|t| t.proxmox_vmid = Some(101)), None, "net0"), Err("proxmox_vmid_protected"));
    assert_eq!(build_pve_quarantine_plan(&with(|t| t.proxmox_vmid = Some(42)), None, "net0"), Err("proxmox_vmid_out_of_range"));
}

#[test]
fn pve_plans_never_use_a_shell() {
    let plans = [
        build_pve_quarantine_plan(&base(), None, "net0").unwrap(),
        build_pve_quarantine_plan_with_nic(&base(), Some(666), "net0", Some(NIC)).unwrap(),
    ];
    for step in plans.iter().flat_map(|p| p.apply_steps.iter().chain(p.release_steps.iter())) {
        assert!(step.program == PVE_QM || step.program == PVE_FIREWALL, "{step:?}");
        assert!(step.args.iter().all(|a| !a.contains(' ') && !a.contains(';') && !a.contains('$') && !a.contains('`')));
    }
}

// --- HTTP descriptors ------------------------------------------------------------------------

#[test]
fn unifi_specs() {
    let t = base();
    let q = build_unifi_spec("default", &t, DriverAction::Quarantine).unwrap();
    assert_eq!((q.method, q.path.as_str(), q.content_type), ("POST", "/proxy/network/api/s/default/cmd/stamgr", "application/json"));
    assert_eq!(q.body_json, r#"{"cmd":"block-sta","mac":"02:00:5e:00:53:01"}"#);
    parse_canonical(&q.body_json);
    let r = build_unifi_spec("default", &t, DriverAction::Release).unwrap();
    assert_eq!(r.body_json, r#"{"cmd":"unblock-sta","mac":"02:00:5e:00:53:01"}"#);
    let s = build_unifi_spec("x7k2p9q1", &t, DriverAction::Status).unwrap();
    assert_eq!((s.method, s.path.as_str(), s.body_json.as_str()), ("GET", "/proxy/network/api/s/x7k2p9q1/stat/user/02:00:5e:00:53:01", ""));
    // A MAC is required; an address alone is not enough.
    assert_eq!(build_unifi_spec("default", &with(|t| t.target_mac = None), DriverAction::Quarantine), Err("target_mac_missing"));
}

#[test]
fn opnsense_specs() {
    let t = base();
    let q = build_opnsense_spec("SpudQuarantine", &t, DriverAction::Quarantine).unwrap();
    assert_eq!((q.method, q.path.as_str()), ("POST", "/api/firewall/alias_util/add/SpudQuarantine"));
    assert_eq!(q.body_json, r#"{"address":"198.51.100.20"}"#);
    let r = build_opnsense_spec("SpudQuarantine", &t, DriverAction::Release).unwrap();
    assert_eq!((r.method, r.path.as_str(), r.body_json.as_str()), ("POST", "/api/firewall/alias_util/delete/SpudQuarantine", q.body_json.as_str()));
    let s = build_opnsense_spec("SpudQuarantine", &t, DriverAction::Status).unwrap();
    assert_eq!((s.method, s.path.as_str(), s.body_json.as_str()), ("GET", "/api/firewall/alias_util/list/SpudQuarantine", ""));
    let q6 = build_opnsense_spec("SpudQuarantine", &base_v6(), DriverAction::Quarantine).unwrap();
    assert_eq!(q6.body_json, r#"{"address":"2001:db8::20"}"#);
}

#[test]
fn pfsense_specs() {
    let t = base();
    let s = build_pfsense_spec("SpudQuarantine", &t, DriverAction::Status).unwrap();
    assert_eq!((s.method, s.path.as_str(), s.body_json.as_str()), ("GET", "/api/v2/firewall/aliases?name=SpudQuarantine", ""));
    assert_eq!(build_pfsense_spec("SpudQuarantine", &t, DriverAction::Quarantine), Err("pfsense_needs_alias_id"));
    assert_eq!(build_pfsense_spec("SpudQuarantine", &t, DriverAction::Release), Err("pfsense_needs_alias_id"));
    let q = build_pfsense_change_spec(7, &t, DriverAction::Quarantine).unwrap();
    assert_eq!((q.method, q.path.as_str()), ("PATCH", "/api/v2/firewall/alias"));
    assert_eq!(q.body_json, r#"{"address":["198.51.100.20"],"append":true,"apply":true,"id":7}"#);
    let r = build_pfsense_change_spec(7, &t, DriverAction::Release).unwrap();
    assert_eq!(r.body_json, r#"{"address":["198.51.100.20"],"apply":true,"id":7,"remove":true}"#);
    assert_eq!(build_pfsense_change_spec(7, &t, DriverAction::Status), Err("pfsense_status_uses_lookup"));
}

#[test]
fn mikrotik_specs() {
    let t = base();
    let q = build_mikrotik_spec("spud-quarantine", &t, DriverAction::Quarantine).unwrap();
    assert_eq!((q.method, q.path.as_str()), ("POST", "/rest/ip/firewall/address-list/add"));
    assert_eq!(
        q.body_json,
        r#"{"address":"198.51.100.20","comment":"spudguard:lease-0001","list":"spud-quarantine","timeout":"1800s"}"#
    );
    let s = build_mikrotik_spec("spud-quarantine", &t, DriverAction::Status).unwrap();
    assert_eq!((s.method, s.path.as_str()), ("POST", "/rest/ip/firewall/address-list/print"));
    let v = parse_canonical(&s.body_json);
    let query = v.get(".query").and_then(Value::as_array).unwrap();
    let query: Vec<&str> = query.iter().filter_map(Value::as_str).collect();
    assert_eq!(query, ["list=spud-quarantine", "address=198.51.100.20", "comment=spudguard:lease-0001"]);
    assert_eq!(build_mikrotik_spec("spud-quarantine", &t, DriverAction::Release), Err("mikrotik_release_needs_entry_id"));
    let r = build_mikrotik_release_spec(&t, "*1A").unwrap();
    assert_eq!((r.method, r.path.as_str(), r.body_json.as_str()), ("DELETE", "/rest/ip/firewall/address-list/*1A", ""));
    for id in ["1A", "*", "*1/../x", "*12345678901234567", "*1g", ""] {
        assert_eq!(build_mikrotik_release_spec(&t, id), Err("entry_id_invalid"), "{id:?}");
    }
}

#[test]
fn openwrt_specs() {
    let t = base();
    let q = build_openwrt_spec(&t, DriverAction::Quarantine).unwrap();
    assert_eq!((q.method, q.path.as_str()), ("POST", "/ubus"));
    assert_eq!(
        q.body_json,
        r#"{"id":1,"jsonrpc":"2.0","method":"call","params":["00000000000000000000000000000000","spudguard_quarantine","quarantine",{"ip":"198.51.100.20","lease_id":"lease-0001","lease_secs":1800,"manager_ip":"192.0.2.10","manager_ports":[1514,8443]}]}"#
    );
    for (action, method) in [(DriverAction::Release, "release"), (DriverAction::Status, "status")] {
        let spec = build_openwrt_spec(&t, action).unwrap();
        let v = parse_canonical(&spec.body_json);
        let params = v.get("params").and_then(Value::as_array).unwrap();
        assert_eq!(params.get(2).and_then(Value::as_str), Some(method));
        assert_eq!(canonical::to_string(params.get(3).unwrap()), r#"{"ip":"198.51.100.20","lease_id":"lease-0001"}"#);
    }
}

#[test]
fn webhook_envelope() {
    let t = base();
    let w = build_webhook_spec(&t, DriverAction::Quarantine).unwrap();
    assert_eq!((w.method, w.path.as_str()), ("POST", "/"));
    assert_eq!(
        w.body_json,
        r#"{"action":"quarantine","host_id":"web01.example.test","lease_id":"lease-0001","lease_secs":1800,"manager_allowed_ports":[1514,8443],"manager_ip":"192.0.2.10","proxmox_node":"pve-a","proxmox_vmid":4242,"reason_code":"positive_attack_persistence","schema":"spudguard.network-host-action.v1","target_ip":"198.51.100.20","target_mac":"02:00:5e:00:53:01"}"#
    );
    // Works with any one selector; absent ones are null.
    let mac_only = with(|t| {
        t.target_ip = None;
        t.proxmox_vmid = None;
        t.proxmox_node = None;
    });
    let v = parse_canonical(&build_webhook_spec(&mac_only, DriverAction::Release).unwrap().body_json);
    assert_eq!(v.get("action").and_then(Value::as_str), Some("release"));
    assert!(v.get("target_ip").unwrap().is_null() && v.get("proxmox_vmid").unwrap().is_null());
    let s = build_webhook_spec(&base_v6(), DriverAction::Status).unwrap();
    let v = parse_canonical(&s.body_json);
    assert_eq!(v.get("target_ip").and_then(Value::as_str), Some("2001:db8::20"));
}

#[test]
fn every_post_body_is_canonical_json() {
    let t = base();
    let mut bodies = Vec::new();
    for action in [DriverAction::Quarantine, DriverAction::Release, DriverAction::Status] {
        bodies.push(build_unifi_spec("default", &t, action).unwrap());
        bodies.push(build_opnsense_spec("SpudQuarantine", &t, action).unwrap());
        bodies.push(build_openwrt_spec(&t, action).unwrap());
        bodies.push(build_webhook_spec(&t, action).unwrap());
    }
    bodies.push(build_pfsense_change_spec(7, &t, DriverAction::Quarantine).unwrap());
    bodies.push(build_mikrotik_spec("spud-quarantine", &t, DriverAction::Quarantine).unwrap());
    bodies.push(build_mikrotik_spec("spud-quarantine", &t, DriverAction::Status).unwrap());
    for spec in bodies {
        assert_eq!(spec.content_type, CONTENT_TYPE_JSON);
        if spec.method == "GET" || spec.method == "DELETE" {
            assert!(spec.body_json.is_empty(), "{spec:?}");
        } else {
            parse_canonical(&spec.body_json);
        }
    }
}

#[test]
fn addresses_are_required_where_the_device_filters_by_address() {
    let t = with(|t| t.target_ip = None);
    let a = DriverAction::Quarantine;
    assert_eq!(build_opnsense_spec("SpudQuarantine", &t, a), Err("target_ip_missing"));
    assert_eq!(build_pfsense_spec("SpudQuarantine", &t, DriverAction::Status), Err("target_ip_missing"));
    assert_eq!(build_pfsense_change_spec(7, &t, a), Err("target_ip_missing"));
    assert_eq!(build_mikrotik_spec("spud-quarantine", &t, a), Err("target_ip_missing"));
    assert_eq!(build_mikrotik_release_spec(&t, "*1"), Err("target_ip_missing"));
    assert_eq!(build_openwrt_spec(&t, a), Err("target_ip_missing"));
    // UniFi and the webhook do not need one.
    build_unifi_spec("default", &t, a).unwrap();
    build_webhook_spec(&t, a).unwrap();
}

#[test]
fn names_that_could_leave_the_path_are_refused() {
    let t = base();
    let a = DriverAction::Quarantine;
    for bad in ["", "..", "../default", "a/b", "a%2fb", "a?b", "a#b", "a b", "a\nb", "défaut", "-site", &"s".repeat(65)] {
        assert_eq!(build_unifi_spec(bad, &t, a), Err("site_invalid"), "{bad:?}");
        assert_eq!(build_mikrotik_spec(bad, &t, a), Err("list_invalid"), "{bad:?}");
    }
    for bad in ["", "..", "../etc", "a/b", "a%2f", "Spud-Q", "1alias", "a b", "a?x=1", &"A".repeat(33)] {
        assert_eq!(build_opnsense_spec(bad, &t, a), Err("alias_invalid"), "{bad:?}");
        assert_eq!(build_pfsense_spec(bad, &t, DriverAction::Status), Err("alias_invalid"), "{bad:?}");
    }
}

// --- webhook signature -----------------------------------------------------------------------

/// The vector spud-ai's escalation webhook checks against Python's `hmac`.
#[test]
fn webhook_signature_matches_the_shared_contract() {
    let want = "sha256=ee4aecc08b5540bc6d55db0194524723c864a6d15163f342e2d3e6281d434d97";
    assert_eq!(sign_webhook_body(b"made-up-secret-0123456789", 1_790_000_000, br#"{"a":1}"#), want);
    // Deterministic, keyed, and the full stop keeps time and body apart.
    let body = build_webhook_spec(&base(), DriverAction::Quarantine).unwrap().body_json;
    let a = sign_webhook_body(b"k", 1_790_000_000, body.as_bytes());
    assert_eq!(a, sign_webhook_body(b"k", 1_790_000_000, body.as_bytes()));
    assert_ne!(a, sign_webhook_body(b"k", 1_790_000_001, body.as_bytes()));
    assert_ne!(a, sign_webhook_body(b"j", 1_790_000_000, body.as_bytes()));
    assert_ne!(sign_webhook_body(b"key", 12, b"3"), sign_webhook_body(b"key", 1, b"23"));
    assert!(a.starts_with("sha256=") && a.len() == 7 + 64);
    // An empty key is still a key.
    assert!(sign_webhook_body(b"", -1, b"").starts_with("sha256="));
}
