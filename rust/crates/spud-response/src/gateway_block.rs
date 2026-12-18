//! Gateway-side timed external C2 / attacker IP blocklist planner (dual-stack IPv4 + IPv6,
//! inbound + outbound on `input`, `forward`, and `output` chains).
//!
//! **Plans only — zero host side effects.** Nothing here invokes `nft` or touches files.
//!
//! Unlike per-host inbound-only blocks, a gateway block protects every LAN device and unmanaged
//! IoT endpoint behind the router/gateway simultaneously, blocking both inbound probes and
//! outbound C2 contact. Kernel `nftables` set timeouts (`60..=86400` s) guarantee automatic
//! expiry even if the manager reboots.
//!
//! **Fail-closed safety guards:**
//! - Refuses all non-globally-routable space: RFC 1918 (`10/8`, `172.16/12`, `192.168/16`),
//!   CGNAT (`100.64/10`), loopback, link-local, multicast, broadcast, unspecified, IPv6 ULA
//!   (`fc00::/7`), IPv6 link-local (`fe80::/10`), and IPv4-mapped non-global addresses.
//! - Refuses any address in caller-supplied `protected_ips` (manager, gateway, DNS, hypervisors).
//! - Caps batch size at [`MAX_BLOCK_BATCH`] and validates every reason slug against a closed ASCII
//!   character class (zero `nft` script injection).

use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Dedicated `nftables` table name for gateway-side external IP blocking.
pub const NFT_EXTBLOCK_TABLE: &str = "spudguard_extblock";
/// IPv4 timed block set name.
pub const NFT_EXTBLOCK_SET_V4: &str = "blocked_ext_v4";
/// IPv6 timed block set name.
pub const NFT_EXTBLOCK_SET_V6: &str = "blocked_ext_v6";
/// Minimum block TTL, seconds (1 minute).
pub const MIN_BLOCK_TTL_SECS: u32 = 60;
/// Maximum block TTL, seconds (24 hours).
pub const MAX_BLOCK_TTL_SECS: u32 = 86_400;
/// Maximum entries accepted in one atomic batch.
pub const MAX_BLOCK_BATCH: usize = 256;
/// Narrowest IPv4 prefix allowed for a CIDR block (`/24` max breadth = 256 hosts).
pub const MIN_BLOCK_PREFIX_V4: u8 = 24;
/// Narrowest IPv6 prefix allowed for a CIDR block (`/48` max breadth).
pub const MIN_BLOCK_PREFIX_V6: u8 = 48;

/// One timed external IP or narrow CIDR block entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalBlockEntry {
    /// Target external IP or CIDR (host bits must be clear for CIDR).
    pub target: IpNet,
    /// Kernel-enforced timeout in seconds (`60..=86400`).
    pub ttl_secs: u32,
    /// Stable reason slug (`[a-z0-9][a-z0-9_-]{2,63}`).
    pub reason_code: String,
}

impl ExternalBlockEntry {
    /// Validate the target is strictly external/global, narrow enough, outside `protected_ips`,
    /// within TTL bounds, and carrying a safe reason slug.
    pub fn validate(&self, protected_ips: &[IpAddr]) -> Result<(), &'static str> {
        if !(MIN_BLOCK_TTL_SECS..=MAX_BLOCK_TTL_SECS).contains(&self.ttl_secs) {
            return Err("block_ttl_out_of_range");
        }
        if !is_safe_reason(&self.reason_code) {
            return Err("block_reason_invalid");
        }
        let net = canonicalize_net(self.target)?;
        check_external_net(net)?;
        for protected in protected_ips {
            let p = protected.to_canonical();
            if net.contains(&p) {
                return Err("block_target_protected");
            }
        }
        Ok(())
    }
}

fn is_safe_reason(s: &str) -> bool {
    let b = s.as_bytes();
    (3..=64).contains(&b.len())
        && b.first().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter().skip(1).all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

fn canonicalize_net(net: IpNet) -> Result<IpNet, &'static str> {
    if net.addr() != net.network() {
        return Err("block_host_bits_set");
    }
    match net {
        IpNet::V4(v4) => {
            if v4.prefix_len() < MIN_BLOCK_PREFIX_V4 {
                return Err("block_prefix_too_broad");
            }
            Ok(IpNet::V4(v4))
        }
        IpNet::V6(v6) => {
            if let Some(mapped) = v6.addr().to_ipv4_mapped() {
                if v6.prefix_len() < 96 + MIN_BLOCK_PREFIX_V4 {
                    return Err("block_prefix_too_broad");
                }
                let p4 = v6.prefix_len().saturating_sub(96);
                let n4 = ipnet::Ipv4Net::new(mapped, p4).map_err(|_| "block_target_invalid")?;
                return Ok(IpNet::V4(n4));
            }
            if v6.prefix_len() < MIN_BLOCK_PREFIX_V6 {
                return Err("block_prefix_too_broad");
            }
            Ok(IpNet::V6(v6))
        }
    }
}

/// True only for globally routable public IPv4 addresses (refuses RFC 1918, CGNAT, loopback,
/// link-local, multicast, broadcast, unspecified, benchmarking, and reserved blocks).
pub fn is_globally_routable_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let private_10 = a == 10;
    let private_172 = a == 172 && (16..=31).contains(&b);
    let private_192 = a == 192 && b == 168;
    let cgnat = a == 100 && (64..=127).contains(&b);
    let this_net = a == 0;
    let loopback = a == 127;
    let link_local = a == 169 && b == 254;
    let benchmark = a == 198 && (b == 18 || b == 19);
    let ietf_proto = a == 192 && b == 0 && c == 0;
    let multicast_or_reserved = a >= 224;
    !(private_10
        || private_172
        || private_192
        || cgnat
        || this_net
        || loopback
        || link_local
        || benchmark
        || ietf_proto
        || multicast_or_reserved)
}

/// True only for globally routable unicast IPv6 (`2000::/3`, excluding unspecified, loopback,
/// multicast, ULA `fc00::/7`, link-local `fe80::/10`, Teredo `2001:0000::/32`, 6to4 `2002::/16`).
pub fn is_globally_routable_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    let Some(&s0) = segs.first() else { return false };
    let Some(&s1) = segs.get(1) else { return false };
    if (s0 & 0xe000) != 0x2000 {
        return false;
    }
    if s0 == 0x2002 || (s0 == 0x2001 && s1 == 0x0000) {
        return false;
    }
    true
}

fn check_external_net(net: IpNet) -> Result<(), &'static str> {
    match net {
        IpNet::V4(v4) => {
            if !is_globally_routable_v4(v4.network()) || !is_globally_routable_v4(v4.broadcast()) {
                return Err("block_target_not_external");
            }
            Ok(())
        }
        IpNet::V6(v6) => {
            if !is_globally_routable_v6(v6.network()) || !is_globally_routable_v6(v6.broadcast()) {
                return Err("block_target_not_external");
            }
            Ok(())
        }
    }
}

fn append_table_and_sets(s: &mut String) {
    let t = NFT_EXTBLOCK_TABLE;
    s.push_str(&format!("add table inet {t}\n"));
    s.push_str(&format!(
        "add set inet {t} {NFT_EXTBLOCK_SET_V4} {{ type ipv4_addr; flags interval, timeout; auto-merge; }}\n"
    ));
    s.push_str(&format!(
        "add set inet {t} {NFT_EXTBLOCK_SET_V6} {{ type ipv6_addr; flags interval, timeout; auto-merge; }}\n"
    ));
    for chain in ["input", "forward", "output"] {
        s.push_str(&format!(
            "add chain inet {t} {chain} {{ type filter hook {chain} priority filter - 10; policy accept; }}\n"
        ));
        s.push_str(&format!("flush chain inet {t} {chain}\n"));
        for (fam, set) in [("ip", NFT_EXTBLOCK_SET_V4), ("ip6", NFT_EXTBLOCK_SET_V6)] {
            s.push_str(&format!("add rule inet {t} {chain} {fam} saddr @{set} drop\n"));
            s.push_str(&format!("add rule inet {t} {chain} {fam} daddr @{set} drop\n"));
        }
    }
}

/// Build an atomic, dual-stack, bidirectional `nft -f -` script adding `entries` with kernel
/// timeouts. Protects every LAN/private range and every IP in `protected_ips`.
pub fn build_gateway_extblock_apply_script(
    entries: &[ExternalBlockEntry],
    protected_ips: &[IpAddr],
) -> Result<String, &'static str> {
    if entries.is_empty() {
        return Err("block_batch_empty");
    }
    if entries.len() > MAX_BLOCK_BATCH {
        return Err("block_batch_too_large");
    }
    for e in entries {
        e.validate(protected_ips)?;
    }
    let t = NFT_EXTBLOCK_TABLE;
    let mut s = String::with_capacity(512 + entries.len() * 80);
    s.push_str("# spudguard gateway external blocklist apply\n");
    append_table_and_sets(&mut s);
    for e in entries {
        let net = canonicalize_net(e.target)?;
        let set = match net {
            IpNet::V4(_) => NFT_EXTBLOCK_SET_V4,
            IpNet::V6(_) => NFT_EXTBLOCK_SET_V6,
        };
        s.push_str(&format!(
            "# reason={}\nadd element inet {t} {set} {{ {net} timeout {}s }}\n",
            e.reason_code, e.ttl_secs
        ));
    }
    Ok(s)
}

/// Build an idempotent `nft -f -` script removing one external IP/CIDR from the timed set.
pub fn build_gateway_extblock_remove_script(target: IpNet, protected_ips: &[IpAddr]) -> Result<String, &'static str> {
    let probe = ExternalBlockEntry { target, ttl_secs: MIN_BLOCK_TTL_SECS, reason_code: "manual_release".into() };
    probe.validate(protected_ips)?;
    let net = canonicalize_net(target)?;
    let t = NFT_EXTBLOCK_TABLE;
    let set = match net {
        IpNet::V4(_) => NFT_EXTBLOCK_SET_V4,
        IpNet::V6(_) => NFT_EXTBLOCK_SET_V6,
    };
    Ok(format!(
        "# spudguard gateway external blocklist remove\n\
         add table inet {t}\n\
         add set inet {t} {set} {{ type {}; flags interval, timeout; auto-merge; }}\n\
         add element inet {t} {set} {{ {net} }}\n\
         delete element inet {t} {set} {{ {net} }}\n",
        match net {
            IpNet::V4(_) => "ipv4_addr",
            IpNet::V6(_) => "ipv6_addr",
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn entry(cidr: &str, ttl: u32) -> ExternalBlockEntry {
        ExternalBlockEntry { target: IpNet::from_str(cidr).unwrap(), ttl_secs: ttl, reason_code: "c2_beacon".into() }
    }

    #[test]
    fn builds_dual_stack_inbound_and_outbound_timed_nft_script() {
        let script = build_gateway_extblock_apply_script(
            &[entry("198.51.100.42/32", 900), entry("2001:db8:beef::/48", 1800)],
            &["192.0.2.1".parse().unwrap()],
        )
        .unwrap();
        assert!(script.contains("add table inet spudguard_extblock"));
        assert!(script.contains("flags interval, timeout; auto-merge;"));
        assert!(script.contains("hook input priority filter - 10"));
        assert!(script.contains("hook forward priority filter - 10"));
        assert!(script.contains("hook output priority filter - 10"));
        assert!(script.contains("ip saddr @blocked_ext_v4 drop"));
        assert!(script.contains("ip daddr @blocked_ext_v4 drop"));
        assert!(script.contains("ip6 saddr @blocked_ext_v6 drop"));
        assert!(script.contains("ip6 daddr @blocked_ext_v6 drop"));
        assert!(
            script.contains("add element inet spudguard_extblock blocked_ext_v4 { 198.51.100.42/32 timeout 900s }")
        );
        assert!(
            script.contains("add element inet spudguard_extblock blocked_ext_v6 { 2001:db8:beef::/48 timeout 1800s }")
        );
    }

    #[test]
    fn refuses_private_lan_cgnat_loopback_ula_broad_and_protected_ips() {
        let forbidden_v4 = [
            Ipv4Addr::from(0x0a00_0001u32),
            Ipv4Addr::from(0xac10_0505u32),
            Ipv4Addr::from(0xc0a8_0101u32),
            Ipv4Addr::from(0x6440_0001u32),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::from(0xa9fe_0101u32),
            Ipv4Addr::from(0xe000_0001u32),
        ];
        for ip in forbidden_v4 {
            let e = ExternalBlockEntry {
                target: IpNet::from(IpAddr::V4(ip)),
                ttl_secs: 600,
                reason_code: "c2_test".into(),
            };
            assert_eq!(e.validate(&[]), Err("block_target_not_external"), "{ip}");
        }
        // IPv6 ULA, link-local, and loopback refused (constructed numerically).
        let forbidden_v6 = [
            Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfd00, 1, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::LOCALHOST,
        ];
        for ip in forbidden_v6 {
            let e = ExternalBlockEntry {
                target: IpNet::from(IpAddr::V6(ip)),
                ttl_secs: 600,
                reason_code: "c2_test".into(),
            };
            assert_eq!(e.validate(&[]), Err("block_target_not_external"), "{ip}");
        }
        // Overly broad CIDRs refused.
        assert_eq!(entry("198.51.0.0/16", 600).validate(&[]), Err("block_prefix_too_broad"));
        assert_eq!(entry("2001:db8::/32", 600).validate(&[]), Err("block_prefix_too_broad"));
        // Protected IP refused even if inside a valid external /24.
        assert_eq!(
            entry("198.51.100.0/24", 600).validate(&["198.51.100.9".parse().unwrap()]),
            Err("block_target_protected")
        );
        // TTL bounds and injection-safe reason slug enforced.
        assert_eq!(entry("198.51.100.7/32", 30).validate(&[]), Err("block_ttl_out_of_range"));
        let bad_reason = ExternalBlockEntry {
            target: IpNet::from_str("198.51.100.7/32").unwrap(),
            ttl_secs: 300,
            reason_code: "ok; flush ruleset".into(),
        };
        assert_eq!(bad_reason.validate(&[]), Err("block_reason_invalid"));
    }

    #[test]
    fn builds_idempotent_remove_script() {
        let script = build_gateway_extblock_remove_script("198.51.100.7/32".parse().unwrap(), &[]).unwrap();
        assert!(script.contains("delete element inet spudguard_extblock blocked_ext_v4 { 198.51.100.7/32 }"));
    }
}
