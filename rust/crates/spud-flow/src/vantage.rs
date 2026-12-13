//! Gateway vantage coverage.
//!
//! A flow exporter on the gateway sees only traffic that crosses the gateway. Two hosts on the
//! same subnet talk through the switch and the gateway never sees it, so an empty answer for that
//! pair means **"outside this vantage"**, not "nothing happened". This module classifies an address
//! pair against the gateway's attached subnets and turns an empty query result into an explicit
//! [`Absence`] that never reads as a clean result when the pair was never visible.
//!
//! The subnet list is operator configuration; nothing is guessed. With no subnets configured every
//! pair is [`Coverage::Unknown`]. [`Coverage::Covered`] only says the pair would cross the gateway;
//! it does not prove that the exporter exports that interface.

use crate::error::FlowError;
use crate::model::normalize_ip;
use ipnet::IpNet;
use std::net::IpAddr;

/// Most attached subnets a vantage may list (work per classification is linear in this).
pub const MAX_SUBNETS: usize = 256;

/// Why a pair is not visible from the gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotCovered {
    /// Both endpoints are in the same attached subnet: switched, never routed.
    SameSubnet,
    /// An endpoint is link-local, multicast or broadcast: never forwarded by a router.
    LinkLocalOrMulticast,
}

/// Why coverage could not be decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnknownWhy {
    /// No attached subnets are configured.
    NoTopology,
    /// Neither endpoint is in a configured subnet.
    NeitherEndpointKnown,
    /// The endpoints are of different address families.
    FamilyMismatch,
}

/// Whether a src/dst pair would be visible to a gateway-side exporter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coverage {
    /// The pair would cross the gateway.
    Covered,
    /// The pair does not cross the gateway; the exporter cannot have seen it.
    NotCovered(NotCovered),
    /// Not decidable from the configured topology.
    Unknown(UnknownWhy),
}

impl Coverage {
    /// Every coverage label, in a fixed order.
    pub const ALL: [Coverage; 6] = [
        Coverage::Covered,
        Coverage::NotCovered(NotCovered::SameSubnet),
        Coverage::NotCovered(NotCovered::LinkLocalOrMulticast),
        Coverage::Unknown(UnknownWhy::NoTopology),
        Coverage::Unknown(UnknownWhy::NeitherEndpointKnown),
        Coverage::Unknown(UnknownWhy::FamilyMismatch),
    ];

    /// Stable snake_case label for output files: `crosses_gateway`, `same_subnet`, `never_routed`,
    /// `unknown_no_topology`, `unknown_neither_endpoint_known` or `unknown_family_mismatch`.
    pub fn label(self) -> &'static str {
        match self {
            Coverage::Covered => "crosses_gateway",
            Coverage::NotCovered(NotCovered::SameSubnet) => "same_subnet",
            Coverage::NotCovered(NotCovered::LinkLocalOrMulticast) => "never_routed",
            Coverage::Unknown(UnknownWhy::NoTopology) => "unknown_no_topology",
            Coverage::Unknown(UnknownWhy::NeitherEndpointKnown) => "unknown_neither_endpoint_known",
            Coverage::Unknown(UnknownWhy::FamilyMismatch) => "unknown_family_mismatch",
        }
    }

    /// The inverse of [`Coverage::label`]; `None` for anything else.
    pub fn from_label(label: &str) -> Option<Coverage> {
        Coverage::ALL.into_iter().find(|c| c.label() == label)
    }
}

/// What an empty or non-empty query result means. `NoneSeen` is the only variant that reads as
/// "nothing happened", and only when the pair is covered and the stream is complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Absence {
    /// Matching flows were seen.
    Seen(u64),
    /// Covered pair, complete stream, no matching flow.
    NoneSeen,
    /// Covered pair but the stream has known gaps, so absence proves nothing.
    Incomplete,
    /// The pair never crosses this vantage: not covered, say nothing about activity.
    NotCovered(NotCovered),
    /// Coverage unknown: say nothing about activity.
    Unknown(UnknownWhy),
}

impl Absence {
    /// True only for a genuine "nothing seen in a covered, complete view".
    pub fn is_clean(self) -> bool {
        matches!(self, Absence::NoneSeen)
    }
}

/// The gateway's attached subnets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GatewayVantage {
    subnets: Vec<IpNet>,
}

impl GatewayVantage {
    /// A vantage with no topology: every pair classifies as [`UnknownWhy::NoTopology`].
    pub fn none() -> Self {
        GatewayVantage::default()
    }

    /// Build from attached subnets (at most [`MAX_SUBNETS`]).
    pub fn new(subnets: Vec<IpNet>) -> Result<Self, FlowError> {
        if subnets.len() > MAX_SUBNETS {
            return Err(FlowError::Config("too_many_vantage_subnets"));
        }
        Ok(GatewayVantage { subnets })
    }

    /// Number of attached subnets.
    pub fn len(&self) -> usize {
        self.subnets.len()
    }

    /// True when no subnet is configured.
    pub fn is_empty(&self) -> bool {
        self.subnets.is_empty()
    }

    /// Index of the most specific attached subnet containing `ip`.
    fn home(&self, ip: &IpAddr) -> Option<usize> {
        self.subnets
            .iter()
            .enumerate()
            .filter(|(_, n)| n.contains(ip))
            .max_by_key(|(_, n)| n.prefix_len())
            .map(|(i, _)| i)
    }

    /// Classify one pair.
    pub fn classify(&self, src: IpAddr, dst: IpAddr) -> Coverage {
        let (src, dst) = (normalize_ip(src), normalize_ip(dst));
        if src.is_ipv4() != dst.is_ipv4() {
            return Coverage::Unknown(UnknownWhy::FamilyMismatch);
        }
        if never_routed(&src) || never_routed(&dst) {
            return Coverage::NotCovered(NotCovered::LinkLocalOrMulticast);
        }
        if self.subnets.is_empty() {
            return Coverage::Unknown(UnknownWhy::NoTopology);
        }
        match (self.home(&src), self.home(&dst)) {
            (Some(a), Some(b)) if a == b => Coverage::NotCovered(NotCovered::SameSubnet),
            (None, None) => Coverage::Unknown(UnknownWhy::NeitherEndpointKnown),
            _ => Coverage::Covered,
        }
    }

    /// Turn a query result into an explicit statement. `matched` is the number of flows found for
    /// the pair; `stream_complete` is false when the exporter stream has unresolved gaps.
    pub fn absence(&self, src: IpAddr, dst: IpAddr, matched: u64, stream_complete: bool) -> Absence {
        if matched > 0 {
            return Absence::Seen(matched);
        }
        match self.classify(src, dst) {
            Coverage::NotCovered(why) => Absence::NotCovered(why),
            Coverage::Unknown(why) => Absence::Unknown(why),
            Coverage::Covered if stream_complete => Absence::NoneSeen,
            Coverage::Covered => Absence::Incomplete,
        }
    }
}

fn never_routed(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_link_local() || v.is_multicast() || v.is_broadcast(),
        IpAddr::V6(v) => v.is_multicast() || (v.segments()[0] & 0xffc0) == 0xfe80,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn vantage() -> GatewayVantage {
        GatewayVantage::new(vec![
            "192.0.2.0/25".parse().unwrap(),
            "198.51.100.0/24".parse().unwrap(),
            "2001:db8:50::/48".parse().unwrap(),
        ])
        .unwrap()
    }

    #[test]
    fn same_subnet_pair_is_not_covered_and_never_reads_as_nothing_seen() {
        let v = vantage();
        assert_eq!(v.classify(ip("192.0.2.10"), ip("192.0.2.20")), Coverage::NotCovered(NotCovered::SameSubnet));
        let a = v.absence(ip("192.0.2.10"), ip("192.0.2.20"), 0, true);
        assert_eq!(a, Absence::NotCovered(NotCovered::SameSubnet));
        assert!(!a.is_clean(), "a pair the gateway cannot see is not a clean result");
        // Even a complete stream does not turn an uncovered pair into "none seen".
        assert_ne!(v.absence(ip("192.0.2.10"), ip("192.0.2.20"), 0, true), Absence::NoneSeen);
    }

    #[test]
    fn routed_pair_is_covered_and_empty_means_none_seen_only_when_complete() {
        let v = vantage();
        assert_eq!(v.classify(ip("192.0.2.10"), ip("198.51.100.7")), Coverage::Covered);
        assert_eq!(v.classify(ip("192.0.2.10"), ip("203.0.113.9")), Coverage::Covered, "internet side");
        assert_eq!(v.absence(ip("192.0.2.10"), ip("198.51.100.7"), 0, true), Absence::NoneSeen);
        assert!(v.absence(ip("192.0.2.10"), ip("198.51.100.7"), 0, true).is_clean());
        assert_eq!(v.absence(ip("192.0.2.10"), ip("198.51.100.7"), 0, false), Absence::Incomplete);
        assert!(!v.absence(ip("192.0.2.10"), ip("198.51.100.7"), 0, false).is_clean());
        assert_eq!(v.absence(ip("192.0.2.10"), ip("198.51.100.7"), 3, false), Absence::Seen(3));
    }

    #[test]
    fn unknown_topology_is_unknown_not_clean() {
        let none = GatewayVantage::none();
        assert_eq!(none.classify(ip("192.0.2.10"), ip("192.0.2.20")), Coverage::Unknown(UnknownWhy::NoTopology));
        assert!(!none.absence(ip("192.0.2.10"), ip("192.0.2.20"), 0, true).is_clean());
        let v = vantage();
        assert_eq!(
            v.classify(ip("203.0.113.1"), ip("203.0.113.2")),
            Coverage::Unknown(UnknownWhy::NeitherEndpointKnown)
        );
        assert_eq!(v.classify(ip("192.0.2.1"), ip("2001:db8:50::1")), Coverage::Unknown(UnknownWhy::FamilyMismatch));
    }

    #[test]
    fn link_local_and_multicast_never_cross_a_gateway() {
        let v = vantage();
        for (a, b) in [("fe80::1", "fe80::2"), ("169.254.1.1", "198.51.100.5"), ("192.0.2.1", "224.0.0.251"), ("2001:db8:50::1", "ff02::fb")] {
            assert_eq!(v.classify(ip(a), ip(b)), Coverage::NotCovered(NotCovered::LinkLocalOrMulticast), "{a} {b}");
        }
        assert_eq!(
            GatewayVantage::none().classify(ip("fe80::1"), ip("fe80::2")),
            Coverage::NotCovered(NotCovered::LinkLocalOrMulticast),
            "link-local is uncovered even with no topology"
        );
    }

    #[test]
    fn most_specific_subnet_wins_and_ipv4_mapped_addresses_normalise() {
        let v = GatewayVantage::new(vec!["192.0.2.0/24".parse().unwrap(), "192.0.2.128/25".parse().unwrap()]).unwrap();
        assert_eq!(v.classify(ip("192.0.2.1"), ip("192.0.2.200")), Coverage::Covered, "different attached networks");
        assert_eq!(v.classify(ip("192.0.2.130"), ip("192.0.2.200")), Coverage::NotCovered(NotCovered::SameSubnet));
        assert_eq!(
            v.classify(ip("::ffff:192.0.2.130"), ip("192.0.2.200")),
            Coverage::NotCovered(NotCovered::SameSubnet)
        );
    }

    #[test]
    fn subnet_list_is_bounded() {
        let many: Vec<IpNet> = (0..=MAX_SUBNETS).map(|i| format!("10.{}.{}.0/24", i / 256, i % 256).parse().unwrap()).collect();
        assert_eq!(GatewayVantage::new(many).unwrap_err().code(), "too_many_vantage_subnets");
    }
}
