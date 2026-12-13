//! Bounded, read-only flow snapshot adapter and exact typed filters.
use crate::{
    error::{ConsoleError, Result},
    sources::{Reading, Why},
};
use spud_proto::traffic::{TrafficRow, TrafficSnapshot};
use std::{net::IpAddr, path::PathBuf};

/// Display data only; no implied enrollment, freshness or authority.
pub trait TrafficSource: Send + Sync {
    fn traffic(&self) -> Reading<TrafficSnapshot>;
}

impl TrafficSource for crate::sources::Unwired {
    fn traffic(&self) -> Reading<TrafficSnapshot> {
        Reading::not_wired()
    }
}

/// Explicitly configured private snapshot. Every read revalidates size, mode and schema.
pub struct TrafficFile(pub PathBuf);
impl TrafficFile {
    pub fn read(&self) -> Result<TrafficSnapshot> {
        if !self.0.is_absolute() {
            return Err(ConsoleError::new(503, "traffic_unavailable"));
        }
        let bytes = spud_store::fs::read_private_file_bounded(
            &self.0,
            spud_proto::traffic::MAX_BYTES as u64,
            spud_store::fs::ModeRule::OwnerOnly,
        )
        .map_err(|_| ConsoleError::new(503, "traffic_unavailable"))?;
        TrafficSnapshot::parse(&bytes).map_err(|_| ConsoleError::new(503, "traffic_unavailable"))
    }
}
impl TrafficSource for TrafficFile {
    fn traffic(&self) -> Reading<TrafficSnapshot> {
        match self.read() {
            Ok(snapshot) => Reading::Available(snapshot),
            Err(_) => Reading::Unavailable(Why::ReadFailed),
        }
    }
}

/// Exact matches only. Interface is scoped by the exporter/domain/listener shown in every row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrafficFilter {
    pub ip: Option<IpAddr>,
    pub protocol: Option<u8>,
    pub port: Option<u16>,
    pub interface: Option<u32>,
}

impl TrafficFilter {
    pub fn parse(query: &str) -> Result<Self> {
        // Bounded form grammar, including browser-encoded IPv6 colons. Malformed escapes refuse.
        if query.len() > 256
            || query.bytes().any(|b| !(b.is_ascii_alphanumeric() || b"=&:.%+".contains(&b)))
            || query.bytes().enumerate().any(|(i, b)| {
                b == b'%'
                    && (!query.as_bytes().get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                        || !query.as_bytes().get(i + 2).is_some_and(u8::is_ascii_hexdigit))
            })
        {
            return Err(ConsoleError::invalid_query());
        }
        let params = crate::api::parse_query(query)?;
        crate::api::only(&params, &["ip", "protocol", "port", "interface"])?;
        let mut filter = Self::default();
        for (key, value) in params {
            if value.is_empty() {
                continue;
            }
            match key.as_str() {
                "ip" => filter.ip = Some(value.parse().map_err(|_| ConsoleError::invalid_query())?),
                "protocol" => {
                    filter.protocol = Some(match value.as_str() {
                        "TCP" => 6,
                        "UDP" => 17,
                        "ICMP" => 1,
                        "ICMPv6" => 58,
                        _ => decimal(&value)?,
                    })
                }
                "port" => filter.port = Some(decimal(&value)?),
                "interface" => filter.interface = Some(decimal(&value)?),
                _ => return Err(ConsoleError::invalid_query()),
            }
        }
        Ok(filter)
    }

    pub fn matches(&self, row: &TrafficRow) -> bool {
        self.ip.is_none_or(|ip| row.key.src == ip || row.key.dst == ip)
            && self.protocol.is_none_or(|p| row.key.protocol == p)
            && self.port.is_none_or(|p| row.key.src_port == p || row.key.dst_port == p)
            && self.interface.is_none_or(|i| row.key.in_if == i || row.key.out_if == i)
    }

    /// Canonical query, built only from typed fields. Safe in an escaped HTML link.
    pub fn query(&self) -> String {
        let mut fields = Vec::new();
        if let Some(ip) = self.ip {
            fields.push(format!("ip={ip}"));
        }
        if let Some(p) = self.protocol {
            fields.push(format!("protocol={p}"));
        }
        if let Some(p) = self.port {
            fields.push(format!("port={p}"));
        }
        if let Some(i) = self.interface {
            fields.push(format!("interface={i}"));
        }
        fields.join("&")
    }
}

fn decimal<T: std::str::FromStr>(text: &str) -> Result<T> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConsoleError::invalid_query());
    }
    text.parse().map_err(|_| ConsoleError::invalid_query())
}

/// What the row's ports usually carry ([`spud_proto::ip_intel::classify_port`], offline): the
/// destination port's service, else the source port's (a reply from a service), else the
/// destination's own classification. `None` for a transport without ports (ICMP and others).
pub fn port_intel(row: &TrafficRow) -> Option<spud_proto::ip_intel::PortIntel> {
    use spud_proto::ip_intel::{PortRisk, classify_port};
    let proto = match row.key.protocol {
        6 => "tcp",
        17 => "udp",
        132 => "sctp",
        _ => return None,
    };
    let dst = classify_port(proto, row.key.dst_port);
    let src = classify_port(proto, row.key.src_port);
    let known = |p: &spud_proto::ip_intel::PortIntel| !matches!(p.risk, PortRisk::Ephemeral | PortRisk::Unregistered);
    Some(if known(&dst) || !known(&src) { dst } else { src })
}

/// Standard port hints, not application identification or attack detections: `"HTTPS port
/// hint"`, `"SSH port hint"`, from the built-in table of well-known, admin, database,
/// control-plane and suspicious ports; `"Unclassified"` otherwise.
pub fn service_hint(row: &TrafficRow) -> String {
    match port_intel(row) {
        Some(p) if !matches!(p.risk, spud_proto::ip_intel::PortRisk::Ephemeral | spud_proto::ip_intel::PortRisk::Unregistered) => {
            let name = if p.service.len() <= 6 { p.service.to_ascii_uppercase() } else { p.service.to_owned() };
            format!("{name} port hint")
        }
        _ => "Unclassified".to_owned(),
    }
}

pub fn protocol_name(protocol: u8) -> String {
    match protocol {
        1 => "ICMP".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        58 => "ICMPv6".into(),
        0 => "Unknown (0)".into(),
        n => format!("IP protocol {n}"),
    }
}

/// Typed-only CSV: no arbitrary strings, names, payloads or spreadsheet formulas.
pub fn csv(snapshot: &TrafficSnapshot, filter: &TrafficFilter) -> String {
    let mut out = String::from(
        "listener,exporter,version,domain,source,destination,source_port,destination_port,protocol,input_interface,output_interface,records,known_bytes,known_packets,missing_byte_records,missing_packet_records,counter_saturated,first_receipt_ns,last_receipt_ns\r\n",
    );
    for row in snapshot.rows.iter().filter(|r| filter.matches(r)) {
        use std::fmt::Write;
        let k = &row.key;
        let _ = write!(
            out,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\r\n",
            k.listener,
            k.exporter,
            k.version,
            k.domain,
            k.src,
            k.dst,
            k.src_port,
            k.dst_port,
            k.protocol,
            k.in_if,
            k.out_if,
            row.records,
            row.bytes.map(|n| n.to_string()).unwrap_or_default(),
            row.packets.map(|n| n.to_string()).unwrap_or_default(),
            row.missing_byte_records,
            row.missing_packet_records,
            row.counter_saturated,
            row.first_ns,
            row.last_ns
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use spud_proto::traffic::TrafficKey;

    fn row(protocol: u8, src_port: u16, dst_port: u16) -> TrafficRow {
        TrafficRow {
            key: TrafficKey {
                listener: 1,
                exporter: "192.0.2.1:2055".parse().unwrap(),
                version: 9,
                domain: 0,
                src: "192.0.2.10".parse().unwrap(),
                dst: "198.51.100.20".parse().unwrap(),
                src_port,
                dst_port,
                protocol,
                in_if: 0,
                out_if: 0,
            },
            records: 1,
            bytes: Some(10),
            packets: Some(1),
            missing_byte_records: 0,
            missing_packet_records: 0,
            counter_saturated: false,
            first_ns: 0,
            last_ns: 0,
        }
    }

    #[test]
    fn service_hints_come_from_the_offline_port_table() {
        assert_eq!(service_hint(&row(6, 50_000, 443)), "HTTPS port hint");
        assert_eq!(service_hint(&row(6, 50_000, 22)), "SSH port hint");
        assert_eq!(service_hint(&row(17, 50_000, 53)), "DNS port hint");
        // More than the six of old: a database, remote desktop, a suspicious default.
        assert_eq!(service_hint(&row(6, 50_000, 5432)), "postgresql port hint");
        assert_eq!(service_hint(&row(6, 50_000, 3389)), "RDP port hint");
        assert_eq!(port_intel(&row(6, 50_000, 4444)).map(|p| p.risk), Some(spud_proto::ip_intel::PortRisk::Suspicious));
        // A reply from a service is named by its source port; nothing known is unclassified.
        assert_eq!(service_hint(&row(6, 443, 50_000)), "HTTPS port hint");
        assert_eq!(service_hint(&row(6, 50_000, 50_001)), "Unclassified");
        assert_eq!(service_hint(&row(1, 0, 0)), "Unclassified");
        assert!(port_intel(&row(1, 0, 0)).is_none());
    }
}
