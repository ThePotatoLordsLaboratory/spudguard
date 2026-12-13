//! Bounded display-only traffic summaries. These are observations, never action authority.
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

/// Versioned summary format, shared by the flow producer and console reader.
pub const SCHEMA: &str = "spudguard.traffic_snapshot/v1";
/// Fixed table capacity. New keys beyond this cap are counted, never allocated.
pub const MAX_ROWS: usize = 128;
/// Complete encoded snapshot ceiling.
pub const MAX_BYTES: usize = 128 * 1024;

/// One directed tuple within an explicit listener/exporter/domain/interface scope.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct TrafficKey {
    /// Caller-supplied collector listener namespace; not authentication.
    pub listener: u32,
    /// Reported exporter socket, preserving port and IPv6 scope.
    pub exporter: SocketAddr,
    /// NetFlow v9 (9) or IPFIX (10).
    pub version: u16,
    /// Exporter observation domain.
    pub domain: u32,
    /// Reported source address.
    pub src: IpAddr,
    /// Reported destination address.
    pub dst: IpAddr,
    /// Source port; zero may mean unavailable in legacy projections.
    pub src_port: u16,
    /// Destination port; zero may mean unavailable in legacy projections.
    pub dst_port: u16,
    /// IP protocol number; zero may mean unavailable.
    pub protocol: u8,
    /// Input interface index; zero means unknown/unspecified.
    pub in_if: u32,
    /// Output interface index; zero means unknown/unspecified.
    pub out_if: u32,
}

/// Retained counters for a tuple. Known sums are lower bounds when data is incomplete.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrafficRow {
    /// Tuple and observation namespace.
    pub key: TrafficKey,
    /// Number of admitted records in this row.
    pub records: u64,
    /// Sum of available byte counters; null when every record lacks one. Never sampling-scaled.
    pub bytes: Option<u64>,
    /// Sum of available packet counters; null when every record lacks one.
    pub packets: Option<u64>,
    /// Records without a byte counter.
    pub missing_byte_records: u64,
    /// Records without a packet counter.
    pub missing_packet_records: u64,
    /// A known counter sum reached the integer ceiling; totals are lower bounds.
    pub counter_saturated: bool,
    /// Earliest reported receipt time, Unix nanoseconds.
    pub first_ns: u64,
    /// Latest reported receipt time, Unix nanoseconds.
    pub last_ns: u64,
}

/// Bounded cumulative collection epoch. No payloads, names, geolocation or implied trust.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrafficSnapshot {
    /// Must equal [`SCHEMA`].
    pub schema: String,
    /// Earliest reported receipt time across all supplied records.
    pub started_ns: u64,
    /// Latest reported receipt time across all supplied records, not publication time.
    pub observed_ns: u64,
    /// Supplied records, including capacity omissions.
    pub records_seen: u64,
    /// Records whose new tuple could not fit the fixed table.
    pub omitted_records: u64,
    /// Retained scoped tuples, at most [`MAX_ROWS`].
    pub rows: Vec<TrafficRow>,
}

impl TrafficSnapshot {
    /// Validate display invariants. This does not authenticate the producer or source.
    pub fn validate(&self) -> bool {
        if self.schema != SCHEMA || self.rows.len() > MAX_ROWS || self.started_ns > self.observed_ns {
            return false;
        }
        let mut total = self.omitted_records;
        for (index, row) in self.rows.iter().enumerate() {
            if row.records == 0
                || !matches!(row.key.version, 9 | 10)
                || row.key.src.is_ipv4() != row.key.dst.is_ipv4()
                || row.first_ns > row.last_ns
                || row.first_ns < self.started_ns
                || row.last_ns > self.observed_ns
                || row.missing_byte_records > row.records
                || row.missing_packet_records > row.records
                || row.bytes.is_none() != (row.missing_byte_records == row.records)
                || row.packets.is_none() != (row.missing_packet_records == row.records)
                || row.counter_saturated != (row.bytes == Some(u64::MAX) || row.packets == Some(u64::MAX))
                || self.rows.iter().take(index).any(|previous| previous.key == row.key)
            {
                return false;
            }
            let Some(next) = total.checked_add(row.records) else {
                return false;
            };
            total = next;
        }
        total == self.records_seen
            && (self.records_seen != 0 || (self.started_ns == 0 && self.observed_ns == 0 && self.rows.is_empty()))
            && (self.omitted_records == 0 || self.rows.len() == MAX_ROWS)
    }

    /// Strict duplicate-key rejecting parser with fixed budgets, followed by semantic validation.
    pub fn parse(raw: &[u8]) -> Result<Self, crate::Rejected> {
        let limits = crate::strict::Limits {
            max_bytes: MAX_BYTES,
            max_depth: 6,
            max_string_bytes: 96,
            max_container_items: MAX_ROWS,
            max_total_values: 7000,
            allow_floats: false,
        };
        let result: Self =
            crate::from_slice(raw, &limits).map_err(|_| crate::Rejected::new("traffic_snapshot_invalid"))?;
        if !result.validate() {
            return Err(crate::Rejected::new("traffic_snapshot_invalid"));
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_snapshot_strict_semantic_boundary() {
        let empty = TrafficSnapshot {
            schema: SCHEMA.into(),
            started_ns: 0,
            observed_ns: 0,
            records_seen: 0,
            omitted_records: 0,
            rows: vec![],
        };
        let bytes = crate::canonical(&empty).unwrap();
        assert_eq!(TrafficSnapshot::parse(bytes.as_bytes()).unwrap(), empty);
        assert!(TrafficSnapshot::parse(bytes.replace("\"rows\":[]", "\"rows\":[],\"rows\":[]").as_bytes()).is_err());
        assert!(TrafficSnapshot::parse(bytes.replace("\"rows\":[]", "\"rows\":[],\"extra\":0").as_bytes()).is_err());
        let mut broken = empty.clone();
        broken.records_seen = 1;
        assert!(!broken.validate());
        broken = empty.clone();
        broken.omitted_records = 1;
        broken.records_seen = 1;
        assert!(!broken.validate());
        assert!(TrafficSnapshot::parse(&vec![b' '; MAX_BYTES + 1]).is_err());
    }
}
