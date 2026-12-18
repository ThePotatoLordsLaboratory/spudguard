//! Site-specific network facts for the flow detector.
//!
//! Which prefixes are IoT, guest or server networks, which hosts are approved
//! administrator workstations, which gateway MAC prefix is excluded from
//! new-device learning and which addresses are the gateway's own are facts about
//! one installation. They come from the
//! operator's private site file and are validated here. An unconfigured install
//! ([`FlowSite::default`]) classifies no network and approves no administrator,
//! so the detector has nothing to match and raises nothing.

use crate::detector::DetectorConfig;
use crate::vantage::{GatewayVantage, MAX_SUBNETS};
use ipnet::IpNet;
use serde::Deserialize;
use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;

/// Most networks or administrators a site may list.
pub const MAX_ENTRIES: usize = 256;

/// A rejected site value. Names the field and a fixed reason, never the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteError {
    /// Dotted configuration path.
    pub field: String,
    /// Fixed reason code.
    pub reason: &'static str,
}

impl fmt::Display for SiteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.reason)
    }
}

impl std::error::Error for SiteError {}

fn fail<T>(field: impl Into<String>, reason: &'static str) -> Result<T, SiteError> {
    Err(SiteError { field: field.into(), reason })
}

/// One named network (first match wins, in listed order).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSite {
    /// CIDR, e.g. `192.0.2.0/26`.
    pub cidr: String,
    /// Display name used in alerts.
    pub name: String,
    /// Untrusted network (IoT, guest, ...).
    #[serde(default)]
    pub untrusted: bool,
    /// A new device here is sensitive.
    #[serde(default)]
    pub sensitive_new_device: bool,
    /// Hosts here may use mail/relay ports.
    #[serde(default)]
    pub server: bool,
    /// The VPN client network (at most one).
    #[serde(default)]
    pub vpn: bool,
}

/// Validated flow-detector site facts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowSite {
    /// Networks in match order.
    #[serde(default)]
    pub network: Vec<NetworkSite>,
    /// Approved administrator workstation addresses.
    #[serde(default)]
    pub admins: Vec<String>,
    /// Gateway MAC prefix (five colon-separated octets) excluded from new-device learning.
    #[serde(default)]
    pub gateway_mac_prefix: Option<String>,
    /// Subnets attached to the flow exporter's gateway, as canonical CIDRs (host bits clear), for
    /// [`FlowSite::gateway_vantage`]. Optional: empty means the topology is not configured and
    /// every pair reports unknown coverage. Never inferred from `network`, which lists named
    /// detector networks, not what the gateway routes between.
    #[serde(default)]
    pub gateway_subnets: Vec<String>,
    /// The gateway's own addresses (exact, canonical text, at most [`MAX_ENTRIES`]). Flows from
    /// these sources are not evaluated by the flow rules. Optional: empty means no source is
    /// skipped. Never inferred from an address's form (such as a last octet of `1`).
    #[serde(default)]
    pub gateway_addresses: Vec<String>,
    /// Authorized local DNS server addresses (exact, canonical text). Excluded from rogue DNS and
    /// DoH/DoT bypass alerts when `detect_doh_dot_bypass = true`.
    #[serde(default)]
    pub dns_servers: Vec<String>,
    /// Opt-in (default `false`): flag hosts querying public DoH/DoT resolvers (port 443/853) or
    /// sending plain DNS (port 53) to external servers instead of `dns_servers`.
    #[serde(default)]
    pub detect_doh_dot_bypass: bool,
    /// Opt-in (default `false`): flag hosts contacting external destinations at suspiciously
    /// periodic intervals (low-CV C2 beaconing).
    #[serde(default)]
    pub detect_c2_beaconing: bool,
}

fn name_ok(s: &str) -> bool {
    (1..=48).contains(&s.len()) && s.bytes().all(|b| (0x20..0x7f).contains(&b)) && s.trim() == s
}

fn parse_prefix(s: &str) -> Option<Vec<u8>> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 5 {
        return None;
    }
    parts
        .iter()
        .map(|p| (p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit())).then(|| u8::from_str_radix(p, 16).ok()).flatten())
        .collect()
}

impl FlowSite {
    /// Check every value without building a config.
    pub fn validate(&self) -> Result<(), SiteError> {
        if self.network.len() > MAX_ENTRIES {
            return fail("flow.network", "too_many_entries");
        }
        if self.admins.len() > MAX_ENTRIES {
            return fail("flow.admins", "too_many_entries");
        }
        for (i, n) in self.network.iter().enumerate() {
            if n.cidr.parse::<IpNet>().is_err() {
                return fail(format!("flow.network[{i}].cidr"), "invalid_cidr");
            }
            if !name_ok(&n.name) {
                return fail(format!("flow.network[{i}].name"), "invalid_name");
            }
            if self.network.iter().take(i).any(|o| o.name == n.name) {
                return fail(format!("flow.network[{i}].name"), "duplicate_name");
            }
        }
        if self.network.iter().filter(|n| n.vpn).count() > 1 {
            return fail("flow.network", "multiple_vpn_networks");
        }
        for (i, a) in self.admins.iter().enumerate() {
            if !a.parse::<IpAddr>().is_ok_and(|ip| ip.to_string() == *a) {
                return fail(format!("flow.admins[{i}]"), "invalid_ip");
            }
        }
        if let Some(p) = &self.gateway_mac_prefix
            && parse_prefix(p).is_none()
        {
            return fail("flow.gateway_mac_prefix", "invalid_mac_prefix");
        }
        if self.gateway_addresses.len() > MAX_ENTRIES {
            return fail("flow.gateway_addresses", "too_many_entries");
        }
        for (i, a) in self.gateway_addresses.iter().enumerate() {
            if !a.parse::<IpAddr>().is_ok_and(|ip| ip.to_string() == *a) {
                return fail(format!("flow.gateway_addresses[{i}]"), "invalid_ip");
            }
            if self.gateway_addresses.iter().take(i).any(|o| o == a) {
                return fail(format!("flow.gateway_addresses[{i}]"), "duplicate_address");
            }
        }
        if self.gateway_subnets.len() > MAX_SUBNETS {
            return fail("flow.gateway_subnets", "too_many_entries");
        }
        for (i, c) in self.gateway_subnets.iter().enumerate() {
            let Ok(net) = c.parse::<IpNet>() else {
                return fail(format!("flow.gateway_subnets[{i}]"), "invalid_cidr");
            };
            if net.addr() != net.network() {
                return fail(format!("flow.gateway_subnets[{i}]"), "host_bits_set");
            }
            if self.gateway_subnets.iter().take(i).any(|o| o.parse::<IpNet>().is_ok_and(|p| p == net)) {
                return fail(format!("flow.gateway_subnets[{i}]"), "duplicate_subnet");
            }
        }
        if self.dns_servers.len() > MAX_ENTRIES {
            return fail("flow.dns_servers", "too_many_entries");
        }
        for (i, a) in self.dns_servers.iter().enumerate() {
            if !a.parse::<IpAddr>().is_ok_and(|ip| ip.to_string() == *a) {
                return fail(format!("flow.dns_servers[{i}]"), "invalid_ip");
            }
            if self.dns_servers.iter().take(i).any(|o| o == a) {
                return fail(format!("flow.dns_servers[{i}]"), "duplicate_address");
            }
        }
        Ok(())
    }

    /// The gateway vantage for these facts. With no `gateway_subnets` configured this is
    /// [`GatewayVantage::none`], which classifies every routable pair as unknown coverage.
    pub fn gateway_vantage(&self) -> Result<GatewayVantage, SiteError> {
        self.validate()?;
        let subnets = self.gateway_subnets.iter().filter_map(|c| c.parse().ok()).collect();
        GatewayVantage::new(subnets).map_err(|_| SiteError { field: "flow.gateway_subnets".into(), reason: "too_many_entries" })
    }

    /// The detector configuration: generic policy (ports, windows, thresholds)
    /// plus these site facts.
    pub fn detector_config(&self) -> Result<DetectorConfig, SiteError> {
        self.validate()?;
        let mut cfg = DetectorConfig::default();
        let names = |pick: fn(&NetworkSite) -> bool| -> HashSet<String> {
            self.network.iter().filter(|n| pick(n)).map(|n| n.name.clone()).collect()
        };
        cfg.networks = self.network.iter().filter_map(|n| n.cidr.parse().ok().map(|c| (c, n.name.clone()))).collect();
        cfg.untrusted = names(|n| n.untrusted);
        cfg.sensitive_new_device = names(|n| n.sensitive_new_device);
        cfg.server_networks = names(|n| n.server);
        cfg.vpn_network = self.network.iter().find(|n| n.vpn).map(|n| n.name.clone()).unwrap_or_default();
        cfg.admins = self.admins.iter().filter_map(|a| a.parse().ok()).collect();
        cfg.gateway_mac_prefix = self.gateway_mac_prefix.as_deref().and_then(parse_prefix).unwrap_or_default();
        cfg.gateways = self.gateway_addresses.iter().filter_map(|a| a.parse().ok()).collect();
        cfg.dns_servers = self.dns_servers.iter().filter_map(|a| a.parse().ok()).collect();
        cfg.detect_doh_dot_bypass = self.detect_doh_dot_bypass;
        cfg.detect_c2_beaconing = self.detect_c2_beaconing;
        Ok(cfg)
    }
}

/// Documentation-range networks for tests (RFC 5737 and RFC 3849 only).
#[doc(hidden)]
pub mod testing {
    use super::{FlowSite, NetworkSite};
    use crate::detector::DetectorConfig;

    fn net(cidr: &str, name: &str, untrusted: bool, sensitive: bool, server: bool, vpn: bool) -> NetworkSite {
        NetworkSite {
            cidr: cidr.into(),
            name: name.into(),
            untrusted,
            sensitive_new_device: sensitive,
            server,
            vpn,
        }
    }

    /// An example site with the same role structure as a typical home network.
    pub fn site() -> FlowSite {
        FlowSite {
            network: vec![
                net("192.0.2.0/25", "MAIN LAN", false, false, false, false),
                net("198.51.100.0/25", "Servers", false, true, true, false),
                net("203.0.113.0/25", "NAS", false, true, true, false),
                net("192.0.2.128/26", "IoT", true, false, false, false),
                net("203.0.113.128/26", "Guest", true, false, false, false),
                net("2001:db8:50::/48", "Printers", true, false, false, false),
                net("2001:db8:60::/48", "Cameras", true, false, false, false),
                net("2001:db8:70::/48", "Game Servers DMZ", true, false, false, false),
                net("192.0.2.192/26", "Management", false, true, false, false),
                net("203.0.113.192/26", "Default", true, false, false, false),
                net("198.51.100.128/25", "VPN", false, false, false, true),
            ],
            admins: ["192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "198.51.100.131"]
                .map(String::from)
                .to_vec(),
            gateway_mac_prefix: Some("02:00:5e:00:53".into()),
            // Not guessed: the example site configures no gateway topology.
            gateway_subnets: Vec::new(),
            gateway_addresses: vec!["192.0.2.1".into()],
            dns_servers: Vec::new(),
            detect_doh_dot_bypass: false,
            detect_c2_beaconing: false,
        }
    }

    /// The detector configuration for [`site`] (falls back to unconfigured on error).
    pub fn detector_config() -> DetectorConfig {
        site().detector_config().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unconfigured_detector_knows_no_networks() {
        let cfg = FlowSite::default().detector_config().unwrap();
        assert!(cfg.networks.is_empty() && cfg.admins.is_empty() && cfg.untrusted.is_empty());
        assert!(cfg.gateway_mac_prefix.is_empty() && cfg.vpn_network.is_empty());
        assert_eq!(cfg, DetectorConfig::default());
    }

    #[test]
    fn example_site_builds_and_bad_values_are_rejected() {
        let cfg = testing::site().detector_config().unwrap();
        assert!(cfg.untrusted.contains("IoT") && cfg.server_networks.contains("NAS"));
        assert_eq!(cfg.vpn_network, "VPN");
        assert_eq!(cfg.gateway_mac_prefix, vec![0x02, 0x00, 0x5e, 0x00, 0x53]);
        let bad = |f: &dyn Fn(&mut FlowSite)| {
            let mut s = testing::site();
            f(&mut s);
            s.validate().unwrap_err().reason
        };
        assert_eq!(bad(&|s| s.network[0].cidr = "not-a-cidr".into()), "invalid_cidr");
        assert_eq!(bad(&|s| s.network[1].name = "MAIN LAN".into()), "duplicate_name");
        assert_eq!(bad(&|s| s.network[0].vpn = true), "multiple_vpn_networks");
        assert_eq!(bad(&|s| s.admins.push("192.0.2.001".into())), "invalid_ip");
        assert_eq!(bad(&|s| s.gateway_mac_prefix = Some("02:00:5e:00".into())), "invalid_mac_prefix");
        assert_eq!(bad(&|s| s.gateway_addresses.push("192.0.2.01".into())), "invalid_ip");
        assert_eq!(bad(&|s| s.gateway_addresses.push("192.0.2.1".into())), "duplicate_address");
        assert_eq!(bad(&|s| s.gateway_addresses = vec!["192.0.2.0/24".into()]), "invalid_ip");
        assert!(cfg.gateways.contains(&"192.0.2.1".parse::<IpAddr>().unwrap()) && cfg.gateways.len() == 1);
        // Older site files have no `gateway_addresses`: they still parse and name no gateway.
        let old: FlowSite = from_json(r#"{"admins":[],"gateway_mac_prefix":"02:00:5e:00:53"}"#);
        assert!(old.detector_config().unwrap().gateways.is_empty());
    }

    #[test]
    fn gateway_subnets_are_optional_and_unconfigured_means_unknown() {
        use crate::vantage::{Coverage, UnknownWhy};
        // The key is absent from older site files: they still parse, and the vantage knows nothing.
        let site: FlowSite = from_json(r#"{"admins":["192.0.2.10"]}"#);
        assert!(site.gateway_subnets.is_empty());
        for v in [site.gateway_vantage().unwrap(), testing::site().gateway_vantage().unwrap(), FlowSite::default().gateway_vantage().unwrap()] {
            assert!(v.is_empty());
            let (a, b) = ("192.0.2.10".parse().unwrap(), "192.0.2.20".parse().unwrap());
            assert_eq!(v.classify(a, b), Coverage::Unknown(UnknownWhy::NoTopology));
            assert!(!v.absence(a, b, 0, true).is_clean(), "no topology never reads as a clean result");
        }
        // The detector config does not depend on the new key.
        assert_eq!(FlowSite::default().detector_config().unwrap(), DetectorConfig::default());
    }

    #[test]
    fn configured_gateway_subnets_build_the_vantage_and_bad_values_are_rejected() {
        use crate::vantage::{Coverage, NotCovered};
        let mut site = testing::site();
        site.gateway_subnets = vec!["192.0.2.0/25".into(), "198.51.100.0/24".into()];
        let v = site.gateway_vantage().unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v.classify("192.0.2.10".parse().unwrap(), "192.0.2.20".parse().unwrap()), Coverage::NotCovered(NotCovered::SameSubnet));
        assert_eq!(v.classify("192.0.2.10".parse().unwrap(), "198.51.100.7".parse().unwrap()), Coverage::Covered);
        let bad = |subnets: &[&str]| {
            let mut s = testing::site();
            s.gateway_subnets = subnets.iter().map(|x| (*x).to_owned()).collect();
            (s.validate().unwrap_err(), s.gateway_vantage().is_err(), s.detector_config().is_err())
        };
        let (e, vantage_err, config_err) = bad(&["192.0.2.0/25", "nope"]);
        assert_eq!((e.field.as_str(), e.reason, vantage_err, config_err), ("flow.gateway_subnets[1]", "invalid_cidr", true, true));
        assert_eq!(bad(&["192.0.2.5/24"]).0.reason, "host_bits_set");
        assert_eq!(bad(&["192.0.2.0/24", "192.0.2.0/24"]).0.reason, "duplicate_subnet");
        let many: Vec<String> = (0..=MAX_SUBNETS).map(|i| format!("10.{}.{}.0/24", i / 256, i % 256)).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(bad(&refs).0.reason, "too_many_entries");
        assert!(!bad(&["a-secret-value"]).0.to_string().contains("a-secret-value"), "the value is never echoed");
    }

    #[test]
    fn flow_hardening_options_validate_and_propagate_to_detector_config() {
        let mut s = testing::site();
        s.dns_servers = vec!["192.0.2.53".into(), "2001:db8::53".into()];
        s.detect_doh_dot_bypass = true;
        s.detect_c2_beaconing = true;
        let cfg = s.detector_config().expect("valid flow hardening site");
        assert!(cfg.detect_doh_dot_bypass);
        assert!(cfg.detect_c2_beaconing);
        assert!(cfg.dns_servers.contains(&"192.0.2.53".parse().unwrap()));
        assert!(cfg.dns_servers.contains(&"2001:db8::53".parse().unwrap()));

        let mut dup = testing::site();
        dup.dns_servers = vec!["192.0.2.53".into(), "192.0.2.53".into()];
        assert_eq!(dup.validate().unwrap_err().reason, "duplicate_address");
        let mut bad_ip = testing::site();
        bad_ip.dns_servers = vec!["not-an-ip".into()];
        assert_eq!(bad_ip.validate().unwrap_err().reason, "invalid_ip");
    }

    fn from_json(json: &str) -> FlowSite {
        serde_json::from_str(json).unwrap()
    }
}
