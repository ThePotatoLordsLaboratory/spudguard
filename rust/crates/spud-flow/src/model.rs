//! Identities, the input envelope and the normalised flow record.

use std::net::{IpAddr, SocketAddr};

/// Export protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Version {
    /// NetFlow v9 (RFC 3954).
    NetflowV9,
    /// IPFIX (RFC 7011), wire version 10.
    Ipfix,
}

impl Version {
    /// The wire version number.
    pub fn wire(self) -> u16 {
        match self {
            Version::NetflowV9 => 9,
            Version::Ipfix => 10,
        }
    }

    /// From the wire version number.
    pub fn from_wire(v: u16) -> Option<Version> {
        match v {
            9 => Some(Version::NetflowV9),
            10 => Some(Version::Ipfix),
            _ => None,
        }
    }
}

/// Map an IPv4-mapped IPv6 address to IPv4 so one exporter has one identity.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// An exporter endpoint: normalised IP plus UDP source port. Different source ports are
/// different exporters (a port change starts cold).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExporterId {
    /// Normalised source address.
    pub ip: IpAddr,
    /// UDP source port.
    pub port: u16,
}

impl ExporterId {
    /// From a socket address.
    pub fn from_socket(a: SocketAddr) -> Self {
        ExporterId { ip: normalize_ip(a.ip()), port: a.port() }
    }
}

/// Template/sequence scope: listener, exporter, protocol version and observation domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StreamKey {
    /// Listener identity.
    pub listener: u32,
    /// Exporter endpoint.
    pub exporter: ExporterId,
    /// Protocol version.
    pub version: Version,
    /// Observation domain (IPFIX) or source id (v9).
    pub domain: u32,
}

/// One received datagram with its receipt metadata. Time is injected by the caller.
#[derive(Clone, Copy, Debug)]
pub struct Datagram<'a> {
    /// UDP payload.
    pub payload: &'a [u8],
    /// Remote endpoint.
    pub peer: SocketAddr,
    /// Listener identity.
    pub listener: u32,
    /// Monotonic receipt time in milliseconds (arbitrary epoch; only differences matter).
    pub mono_ms: u64,
    /// Collector wall-clock receipt time, Unix nanoseconds.
    pub wall_ns: u64,
}

/// How the flow start/end were derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeQuality {
    /// No timestamp fields: both ends are the export time.
    ExportTime,
    /// Converted from exporter fields and plausible.
    Exporter,
    /// A field was implausible or inconsistent; export time was used.
    Fallback,
}

/// Result of resolving a scoped sampling descriptor for one flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopedRate {
    /// No applicable descriptor.
    None,
    /// One packet in `n` is selected (systematic interval, validated).
    OneIn(u32),
    /// Two applicable descriptors disagree.
    Ambiguous,
}

/// Sampling metadata. **Never used to scale a record's counters.** Only the detector's upload rule
/// uses it, for its own estimate (see `detector::upload_scale`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SamplingMeta {
    /// Legacy scalar (305, then 50, then 34 priority); zero when unknown.
    pub compat_rate: u32,
    /// Information element that supplied `compat_rate`.
    pub compat_ie: Option<u16>,
    /// Properly scoped interval for this flow.
    pub scoped: ScopedRate,
}

impl SamplingMeta {
    /// No sampling information.
    pub const UNKNOWN: SamplingMeta = SamplingMeta { compat_rate: 0, compat_ie: None, scoped: ScopedRate::None };
}

/// A traffic counter together with where it came from. A missing counter is
/// [`Counter::Unavailable`], never a real zero; `Measured(0)` means the exporter itself reported zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Counter {
    /// Total reported by the exporter (IPFIX/NetFlow counter field), unscaled.
    Measured(u64),
    /// Counted by this system from packets it parsed itself (used by packet sensors, not exporters).
    Parsed(u64),
    /// The record carried no usable count.
    Unavailable,
}

impl Counter {
    /// The number when one exists.
    pub fn value(self) -> Option<u64> {
        match self {
            Counter::Measured(n) | Counter::Parsed(n) => Some(n),
            Counter::Unavailable => None,
        }
    }

    /// True when a count exists.
    pub fn is_available(self) -> bool {
        self.value().is_some()
    }

    /// Fixed label for output: `measured`, `parsed` or `unavailable`.
    pub fn basis(self) -> &'static str {
        match self {
            Counter::Measured(_) => "measured",
            Counter::Parsed(_) => "parsed",
            Counter::Unavailable => "unavailable",
        }
    }

    /// Compatibility value for the legacy `u64` fields: zero when unavailable. Do not use it to
    /// decide that traffic was small; use [`Counter::value`].
    pub fn legacy(self) -> u64 {
        self.value().unwrap_or(0)
    }
}

/// Exporter-reported flow direction (IE 61 flowDirection). Absence is explicit, never defaulted
/// to ingress (wire value 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlowDirection {
    /// Wire value 0.
    Ingress,
    /// Wire value 1.
    Egress,
    /// The record carried no direction field.
    Missing,
    /// A direction field was present but not a single byte of 0 or 1.
    Invalid,
}

impl FlowDirection {
    /// From a decoded one-byte IE 61 value.
    pub fn from_wire(v: u8) -> FlowDirection {
        match v {
            0 => FlowDirection::Ingress,
            1 => FlowDirection::Egress,
            _ => FlowDirection::Invalid,
        }
    }

    /// Fixed label for output.
    pub fn label(self) -> &'static str {
        match self {
            FlowDirection::Ingress => "ingress",
            FlowDirection::Egress => "egress",
            FlowDirection::Missing => "missing",
            FlowDirection::Invalid => "invalid",
        }
    }

    /// True for ingress or egress.
    pub fn is_known(self) -> bool {
        matches!(self, FlowDirection::Ingress | FlowDirection::Egress)
    }
}

/// A validated traffic record. Both addresses are present and of one family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowRecord {
    /// Exporter that sent it.
    pub exporter: ExporterId,
    /// Protocol version.
    pub version: Version,
    /// Observation domain / source id.
    pub observation_domain_id: u32,
    /// Packet header sequence number, copied unchanged.
    pub sequence_num: u32,
    /// Source address.
    pub src_addr: IpAddr,
    /// Destination address.
    pub dst_addr: IpAddr,
    /// Source port (0 when absent).
    pub src_port: u16,
    /// Destination port (0 when absent).
    pub dst_port: u16,
    /// IP protocol number (0 when absent).
    pub proto: u8,
    /// Exported byte count, **unscaled**. Legacy field: zero when the record had none; see
    /// [`FlowRecord::byte_count`], which tells a real zero from a missing count.
    pub bytes: u64,
    /// Exported packet count, unscaled. Legacy field: zero when absent; see [`FlowRecord::packet_count`].
    pub packets: u64,
    /// Byte count with its basis (measured by the exporter, or unavailable).
    pub byte_count: Counter,
    /// Packet count with its basis.
    pub packet_count: Counter,
    /// Exporter-reported direction, or an explicit missing/invalid state.
    pub direction: FlowDirection,
    /// Source MAC (all-zero when absent, for compatibility).
    pub src_mac: [u8; 6],
    /// Destination MAC (all-zero when absent).
    pub dst_mac: [u8; 6],
    /// Input interface index (0 when absent).
    pub in_if: u32,
    /// Output interface index (0 when absent).
    pub out_if: u32,
    /// TCP flags (0 when absent).
    pub tcp_flags: u16,
    /// Flow start, Unix nanoseconds.
    pub start_ns: u64,
    /// Flow end, Unix nanoseconds.
    pub end_ns: u64,
    /// Provenance of the two times.
    pub time_quality: TimeQuality,
    /// Collector receipt time, Unix nanoseconds.
    pub received_ns: u64,
    /// Sampling metadata.
    pub sampling: SamplingMeta,
}

impl FlowRecord {
    /// Protocol name used by the detector: exact for the supported subset, `unknown` otherwise.
    pub fn proto_name(&self) -> &'static str {
        proto_name(self.proto)
    }
}

/// IP protocol number to detector name.
pub fn proto_name(p: u8) -> &'static str {
    match p {
        0 => "HOPOPT",
        1 => "ICMP",
        6 => "TCP",
        17 => "UDP",
        58 => "IPv6-ICMP",
        _ => "unknown",
    }
}

/// The standard (IANA "Assigned Internet Protocol Numbers") keyword for an IP protocol number,
/// for text a person reads and for the daily network summary. `None` for a number this table does
/// not name: such a number is shown as a number, never as a guess. Record lines, summary lines and
/// the detector projection keep [`proto_name`], which other programs read; this does not change it.
pub fn ip_protocol_name(p: u8) -> Option<&'static str> {
    Some(match p {
        0 => "HOPOPT",
        1 => "ICMP",
        2 => "IGMP",
        4 => "IPv4",
        6 => "TCP",
        8 => "EGP",
        9 => "IGP",
        17 => "UDP",
        27 => "RDP",
        33 => "DCCP",
        41 => "IPv6",
        43 => "IPv6-Route",
        44 => "IPv6-Frag",
        46 => "RSVP",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "IPv6-ICMP",
        59 => "IPv6-NoNxt",
        60 => "IPv6-Opts",
        88 => "EIGRP",
        89 => "OSPFIGP",
        94 => "IPIP",
        97 => "ETHERIP",
        98 => "ENCAP",
        103 => "PIM",
        108 => "IPComp",
        112 => "VRRP",
        115 => "L2TP",
        132 => "SCTP",
        135 => "Mobility Header",
        136 => "UDPLite",
        137 => "MPLS-in-IP",
        139 => "HIP",
        140 => "Shim6",
        143 => "Ethernet",
        _ => return None,
    })
}

/// Lowercase colon-separated MAC.
pub fn format_mac(mac: &[u8; 6]) -> String {
    let mut s = String::with_capacity(17);
    for (i, b) in mac.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        s.push(hex_digit(b >> 4));
        s.push(hex_digit(b & 0x0f));
    }
    s
}

fn hex_digit(n: u8) -> char {
    char::from_digit(u32::from(n), 16).unwrap_or('0')
}

/// Parse `aa:bb:cc:dd:ee:ff` (either case). `None` when malformed.
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = s.split(':');
    for slot in out.iter_mut() {
        let p = parts.next()?;
        if p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *slot = u8::from_str_radix(p, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_keeps_missing_apart_from_zero() {
        assert_eq!(Counter::Measured(0).value(), Some(0));
        assert_eq!(Counter::Unavailable.value(), None);
        assert!(Counter::Measured(0).is_available() && !Counter::Unavailable.is_available());
        assert_ne!(Counter::Measured(0), Counter::Unavailable);
        assert_ne!(Counter::Measured(5), Counter::Parsed(5));
        assert_eq!(Counter::Unavailable.legacy(), 0);
        assert_eq!(Counter::Parsed(7).basis(), "parsed");
        assert_eq!(Counter::Unavailable.basis(), "unavailable");
    }

    #[test]
    fn direction_states_are_explicit() {
        assert_eq!(FlowDirection::from_wire(0), FlowDirection::Ingress);
        assert_eq!(FlowDirection::from_wire(1), FlowDirection::Egress);
        assert_eq!(FlowDirection::from_wire(2), FlowDirection::Invalid);
        assert_eq!(FlowDirection::from_wire(255), FlowDirection::Invalid);
        assert!(!FlowDirection::Missing.is_known() && !FlowDirection::Invalid.is_known());
        assert_ne!(FlowDirection::Missing, FlowDirection::Ingress);
        assert_eq!(FlowDirection::Missing.label(), "missing");
    }

    #[test]
    fn mac_round_trip() {
        let m = [0x02, 0, 0, 0, 0xab, 0x01];
        assert_eq!(format_mac(&m), "02:00:00:00:ab:01");
        assert_eq!(parse_mac("02:00:00:00:AB:01"), Some(m));
        assert_eq!(parse_mac("02:00:00:00:ab"), None);
        assert_eq!(parse_mac("02:00:00:00:ab:01:00"), None);
        assert_eq!(parse_mac("zz:00:00:00:ab:01"), None);
    }

    #[test]
    fn mapped_addresses_normalise() {
        let a: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(normalize_ip(a), "192.0.2.1".parse::<IpAddr>().unwrap());
        let b: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(normalize_ip(b), b);
    }

    #[test]
    fn proto_names() {
        assert_eq!(proto_name(6), "TCP");
        assert_eq!(proto_name(17), "UDP");
        assert_eq!(proto_name(99), "unknown");
    }

    #[test]
    fn ip_protocol_names_are_standard_and_unnamed_numbers_stay_numbers() {
        for (n, name) in [(1, "ICMP"), (2, "IGMP"), (6, "TCP"), (17, "UDP"), (41, "IPv6"), (47, "GRE"), (50, "ESP"), (51, "AH"), (58, "IPv6-ICMP"), (132, "SCTP")] {
            assert_eq!(ip_protocol_name(n), Some(name));
        }
        assert_eq!(ip_protocol_name(253), None, "experimental numbers have no name");
        // The machine-read name is unchanged.
        assert_eq!(proto_name(47), "unknown");
    }
}
