//! Bounded, cumulative traffic summaries for operator display. No actions, sockets or workers.
//!
//! Counters retain the values supplied by records, without sampling expansion. Imported counted
//! lines are claims from a file; caller-supplied scope does not authenticate their exporter.

use crate::model::{FlowRecord, Version, proto_name};
use serde::{Deserialize, Deserializer};
use spud_proto::traffic::{MAX_BYTES, MAX_ROWS, SCHEMA, TrafficKey, TrafficRow, TrafficSnapshot};
use std::io::BufRead;
use std::net::{IpAddr, SocketAddr};

/// Complete counted JSON line ceiling, including a terminating newline when present.
pub const MAX_COUNTED_LINE_BYTES: usize = 8 * 1024;
/// Hard ceiling for a single file import. Exceeding it rejects the complete import.
pub const MAX_IMPORT_RECORDS: u64 = 100_000;

/// Scope absent from the existing counted projection; all three values must be supplied explicitly.
#[derive(Clone, Copy, Debug)]
pub struct CountedScope {
    /// Collector listener namespace, not source authentication.
    pub listener: u32,
    /// Claimed exporter socket, including its port and any IPv6 scope identifier.
    pub exporter: SocketAddr,
    /// Claimed export protocol version.
    pub version: Version,
}

/// A parsed display observation. It carries no authority and does not become detector evidence.
#[derive(Clone, Debug)]
pub struct CountedObservation {
    key: TrafficKey,
    bytes: Option<u64>,
    packets: Option<u64>,
    received_ns: u64,
}

/// Fixed-capacity cumulative table. Existing keys keep accumulating after capacity is reached;
/// records for new keys are counted as omitted. No eviction can hide their existence.
#[derive(Debug)]
pub struct TrafficTracker {
    state: TrafficSnapshot,
}

impl Default for TrafficTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficTracker {
    /// Start an empty cumulative epoch. Storage is bounded independently of input volume.
    pub fn new() -> Self {
        Self {
            state: TrafficSnapshot {
                schema: SCHEMA.to_owned(),
                started_ns: 0,
                observed_ns: 0,
                records_seen: 0,
                omitted_records: 0,
                rows: Vec::with_capacity(MAX_ROWS),
            },
        }
    }

    /// Admit one normalized flow. Uses typed counter values, never the legacy zero fallback.
    /// `FlowRecord`'s exporter representation preserves IP and port; it has no IPv6 scope field.
    pub fn observe(&mut self, listener: u32, record: &FlowRecord) -> Result<(), &'static str> {
        self.observe_counted(&CountedObservation {
            key: TrafficKey {
                listener,
                exporter: SocketAddr::new(record.exporter.ip, record.exporter.port),
                version: record.version.wire(),
                domain: record.observation_domain_id,
                src: record.src_addr,
                dst: record.dst_addr,
                src_port: record.src_port,
                dst_port: record.dst_port,
                protocol: record.proto,
                in_if: record.in_if,
                out_if: record.out_if,
            },
            bytes: record.byte_count.value(),
            packets: record.packet_count.value(),
            received_ns: record.received_ns,
        })
    }

    /// Admit a strictly parsed display observation. Full supplied socket scope is retained.
    pub fn observe_counted(&mut self, observation: &CountedObservation) -> Result<(), &'static str> {
        if observation.key.src.is_ipv4() != observation.key.dst.is_ipv4() {
            return Err("traffic_family_conflict");
        }
        let records_seen = self.state.records_seen.checked_add(1).ok_or("traffic_record_overflow")?;
        if let Some(row) = self.state.rows.iter_mut().find(|row| row.key == observation.key) {
            // Complete all fallible arithmetic before changing the table or epoch counters.
            let records = row.records.checked_add(1).ok_or("traffic_record_overflow")?;
            let missing_bytes = row
                .missing_byte_records
                .checked_add(u64::from(observation.bytes.is_none()))
                .ok_or("traffic_record_overflow")?;
            let missing_packets = row
                .missing_packet_records
                .checked_add(u64::from(observation.packets.is_none()))
                .ok_or("traffic_record_overflow")?;
            let (bytes, bytes_saturated) = add_counter(row.bytes, observation.bytes);
            let (packets, packets_saturated) = add_counter(row.packets, observation.packets);
            row.records = records;
            row.missing_byte_records = missing_bytes;
            row.missing_packet_records = missing_packets;
            row.bytes = bytes;
            row.packets = packets;
            row.counter_saturated |= bytes_saturated || packets_saturated;
            row.first_ns = row.first_ns.min(observation.received_ns);
            row.last_ns = row.last_ns.max(observation.received_ns);
        } else if self.state.rows.len() < MAX_ROWS {
            self.state.rows.push(TrafficRow {
                key: observation.key.clone(),
                records: 1,
                bytes: observation.bytes,
                packets: observation.packets,
                missing_byte_records: u64::from(observation.bytes.is_none()),
                missing_packet_records: u64::from(observation.packets.is_none()),
                counter_saturated: observation.bytes == Some(u64::MAX) || observation.packets == Some(u64::MAX),
                first_ns: observation.received_ns,
                last_ns: observation.received_ns,
            });
        } else {
            self.state.omitted_records = self.state.omitted_records.checked_add(1).ok_or("traffic_record_overflow")?;
        }
        if self.state.records_seen == 0 {
            self.state.started_ns = observation.received_ns;
            self.state.observed_ns = observation.received_ns;
        } else {
            self.state.started_ns = self.state.started_ns.min(observation.received_ns);
            self.state.observed_ns = self.state.observed_ns.max(observation.received_ns);
        }
        self.state.records_seen = records_seen;
        Ok(())
    }

    /// Obtain a validated cumulative snapshot. Times include records omitted at table capacity.
    pub fn snapshot(&self) -> Result<TrafficSnapshot, &'static str> {
        if !self.state.validate() {
            return Err("traffic_snapshot_invalid");
        }
        Ok(self.state.clone())
    }
}

fn add_counter(previous: Option<u64>, next: Option<u64>) -> (Option<u64>, bool) {
    let value = match (previous, next) {
        (Some(a), Some(b)) => Some(a.saturating_add(b)),
        (a, None) => a,
        (None, b) => b,
    };
    (value, value == Some(u64::MAX))
}

#[derive(Deserialize)]
#[serde(try_from = "String")]
enum CounterBasis {
    Measured,
    Parsed,
    Unavailable,
}

impl TryFrom<String> for CounterBasis {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "measured" => Ok(Self::Measured),
            "parsed" => Ok(Self::Parsed),
            "unavailable" => Ok(Self::Unavailable),
            _ => Err("traffic_counter_basis_invalid"),
        }
    }
}

#[derive(Deserialize)]
#[serde(try_from = "String")]
enum Direction {
    Ingress,
    Egress,
    Missing,
    Invalid,
}

impl TryFrom<String> for Direction {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "ingress" => Ok(Self::Ingress),
            "egress" => Ok(Self::Egress),
            "missing" => Ok(Self::Missing),
            "invalid" => Ok(Self::Invalid),
            _ => Err("traffic_direction_invalid"),
        }
    }
}

// deserialize_with makes nullable counters required keys, instead of serde's missing Option default.
fn required_counter<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
    Option::<u64>::deserialize(deserializer)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CountedFields {
    src_addr: IpAddr,
    dst_addr: IpAddr,
    src_port: u16,
    dst_port: u16,
    proto: String,
    proto_num: u8,
    #[serde(deserialize_with = "required_counter")]
    bytes: Option<u64>,
    bytes_basis: CounterBasis,
    #[serde(deserialize_with = "required_counter")]
    packets: Option<u64>,
    packets_basis: CounterBasis,
    #[serde(rename = "direction")]
    _direction: Direction,
    in_if: u32,
    out_if: u32,
    #[serde(rename = "sequence_num")]
    _sequence_num: u32,
    observation_domain_id: u32,
    sampler_address: IpAddr,
    time_received_ns: u64,
    #[serde(rename = "time_flow_start_ns")]
    _time_flow_start_ns: u64,
    #[serde(rename = "time_flow_end_ns")]
    _time_flow_end_ns: u64,
}

/// Strictly parse the existing [`crate::output::counted_line`] projection with explicit missing
/// scope. Duplicate/unknown keys, missing nullable counters, floats, inconsistent counter basis,
/// protocol labels and sampler IPs are refused. Metadata is descriptive and grants no authority.
pub fn parse_counted_line(raw: &[u8], scope: CountedScope) -> Result<CountedObservation, &'static str> {
    let limits = spud_proto::strict::Limits {
        max_bytes: MAX_COUNTED_LINE_BYTES,
        max_depth: 2,
        max_string_bytes: 64,
        max_container_items: 24,
        max_total_values: 48,
        allow_floats: false,
    };
    let fields: CountedFields = spud_proto::from_slice(raw, &limits).map_err(|_| "traffic_counted_invalid")?;
    if fields.sampler_address != scope.exporter.ip() {
        return Err("traffic_sampler_mismatch");
    }
    if fields.proto != proto_name(fields.proto_num)
        || fields.bytes.is_none() != matches!(fields.bytes_basis, CounterBasis::Unavailable)
        || fields.packets.is_none() != matches!(fields.packets_basis, CounterBasis::Unavailable)
        || fields.src_addr.is_ipv4() != fields.dst_addr.is_ipv4()
    {
        return Err("traffic_counted_invalid");
    }
    Ok(CountedObservation {
        key: TrafficKey {
            listener: scope.listener,
            exporter: scope.exporter,
            version: scope.version.wire(),
            domain: fields.observation_domain_id,
            src: fields.src_addr,
            dst: fields.dst_addr,
            src_port: fields.src_port,
            dst_port: fields.dst_port,
            protocol: fields.proto_num,
            in_if: fields.in_if,
            out_if: fields.out_if,
        },
        bytes: fields.bytes,
        packets: fields.packets,
        received_ns: fields.time_received_ns,
    })
}

/// Import a bounded file stream. Every file line must be counted JSON; no partial
/// snapshot is returned if a line or record cap is exceeded or any record is invalid.
pub fn summarize_counted<R: BufRead>(
    reader: &mut R,
    scope: CountedScope,
    max_records: u64,
) -> Result<TrafficSnapshot, &'static str> {
    if max_records == 0 || max_records > MAX_IMPORT_RECORDS {
        return Err("traffic_record_limit_invalid");
    }
    let mut tracker = TrafficTracker::new();
    let mut line = Vec::with_capacity(MAX_COUNTED_LINE_BYTES);
    let mut count = 0u64;
    while read_bounded_line(reader, &mut line)? {
        if count >= max_records {
            return Err("traffic_record_limit_exceeded");
        }
        tracker.observe_counted(&parse_counted_line(&line, scope)?)?;
        count = count.checked_add(1).ok_or("traffic_record_overflow")?;
    }
    tracker.snapshot()
}

fn read_bounded_line<R: BufRead>(reader: &mut R, line: &mut Vec<u8>) -> Result<bool, &'static str> {
    line.clear();
    loop {
        let buffer = reader.fill_buf().map_err(|_| "traffic_input_read_failed")?;
        if buffer.is_empty() {
            return Ok(!line.is_empty());
        }
        let remaining = MAX_COUNTED_LINE_BYTES.saturating_sub(line.len());
        // A caller may supply a BufRead exposing a huge window. Inspect at most the remaining
        // budget plus one byte, so even refusal work is bounded before searching for a newline.
        let inspected =
            buffer.get(..buffer.len().min(remaining.saturating_add(1))).ok_or("traffic_input_read_failed")?;
        let newline = inspected.iter().position(|byte| *byte == b'\n');
        let count = newline.map_or(inspected.len(), |position| position + 1);
        if count > remaining {
            return Err("traffic_line_limit_exceeded");
        }
        let part = buffer.get(..count).ok_or("traffic_input_read_failed")?;
        line.extend_from_slice(part);
        reader.consume(count);
        if newline.is_some() {
            return Ok(true);
        }
    }
}

/// Encode only a valid snapshot, using the project's stored-data canonical serializer.
pub fn encode_snapshot(snapshot: &TrafficSnapshot) -> Result<Vec<u8>, &'static str> {
    if !snapshot.validate() {
        return Err("traffic_snapshot_invalid");
    }
    let bytes = spud_proto::canonical::to_vec_serialize(snapshot).map_err(|_| "traffic_snapshot_encode_failed")?;
    if bytes.len() > MAX_BYTES {
        return Err("traffic_snapshot_limit_exceeded");
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Counter, ExporterId};
    use crate::output::{counted_line, tests_support::record};
    use std::io::{BufReader, Cursor};

    fn scope() -> CountedScope {
        CountedScope { listener: 1, exporter: "192.0.2.1:2055".parse().unwrap(), version: Version::Ipfix }
    }

    #[test]
    fn traffic_scope_separates_listener_exporter_version_domain_and_interfaces() {
        let base = record();
        let mut tracker = TrafficTracker::new();
        tracker.observe(1, &base).unwrap();
        tracker.observe(2, &base).unwrap();
        let mut changed = base.clone();
        changed.exporter.port += 1;
        tracker.observe(1, &changed).unwrap();
        changed = base.clone();
        changed.exporter = ExporterId { ip: "192.0.2.2".parse().unwrap(), port: 2055 };
        tracker.observe(1, &changed).unwrap();
        changed = base.clone();
        changed.version = Version::NetflowV9;
        tracker.observe(1, &changed).unwrap();
        changed = base.clone();
        changed.observation_domain_id += 1;
        tracker.observe(1, &changed).unwrap();
        changed = base.clone();
        changed.in_if += 1;
        tracker.observe(1, &changed).unwrap();
        changed = base;
        changed.out_if += 1;
        tracker.observe(1, &changed).unwrap();
        assert_eq!(tracker.snapshot().unwrap().rows.len(), 8);
    }

    #[test]
    fn traffic_missing_zero_and_saturated_counters_are_explicit_and_unscaled() {
        let mut input = record();
        input.byte_count = Counter::Unavailable;
        input.packet_count = Counter::Unavailable;
        input.bytes = 999;
        input.packets = 999;
        let mut tracker = TrafficTracker::new();
        tracker.observe(1, &input).unwrap();
        let missing = tracker.snapshot().unwrap();
        assert_eq!((missing.rows[0].bytes, missing.rows[0].packets), (None, None));
        input.byte_count = Counter::Measured(0);
        input.packet_count = Counter::Parsed(0);
        tracker.observe(1, &input).unwrap();
        let zero = tracker.snapshot().unwrap();
        assert_eq!((zero.rows[0].bytes, zero.rows[0].packets), (Some(0), Some(0)));
        assert_eq!((zero.rows[0].missing_byte_records, zero.rows[0].missing_packet_records), (1, 1));
        input.byte_count = Counter::Measured(u64::MAX - 1);
        input.packet_count = Counter::Measured(2);
        input.sampling.compat_rate = 1000;
        tracker.observe(1, &input).unwrap();
        input.byte_count = Counter::Parsed(2);
        tracker.observe(1, &input).unwrap();
        let saturated = tracker.snapshot().unwrap();
        assert_eq!(saturated.rows[0].bytes, Some(u64::MAX));
        assert_eq!(saturated.rows[0].packets, Some(4));
        assert!(saturated.rows[0].counter_saturated);
        let encoded = encode_snapshot(&saturated).unwrap();
        assert_eq!(TrafficSnapshot::parse(&encoded).unwrap(), saturated);
    }

    #[test]
    fn traffic_capacity_counts_omissions_and_receipt_bounds_without_eviction() {
        let mut input = record();
        let mut tracker = TrafficTracker::new();
        for port in 0..MAX_ROWS {
            input.src_port = port as u16;
            input.received_ns = 100;
            tracker.observe(1, &input).unwrap();
        }
        input.src_port = 1000;
        input.received_ns = 1;
        tracker.observe(1, &input).unwrap();
        input.received_ns = 200;
        tracker.observe(1, &input).unwrap();
        input.src_port = 0;
        tracker.observe(1, &input).unwrap();
        let snapshot = tracker.snapshot().unwrap();
        assert_eq!((snapshot.rows.len(), snapshot.records_seen, snapshot.omitted_records), (MAX_ROWS, 131, 2));
        assert_eq!((snapshot.started_ns, snapshot.observed_ns), (1, 200));
        assert_eq!(snapshot.rows[0].records, 2);
    }

    #[test]
    fn traffic_record_overflow_refuses_without_mutation() {
        let mut tracker = TrafficTracker::new();
        tracker.observe(1, &record()).unwrap();
        tracker.state.records_seen = u64::MAX;
        tracker.state.rows[0].records = u64::MAX;
        let before = tracker.state.clone();
        assert_eq!(tracker.observe(1, &record()), Err("traffic_record_overflow"));
        assert_eq!(tracker.state, before);
    }

    #[test]
    fn traffic_counted_roundtrip_is_strict_and_keeps_supplied_socket_scope() {
        let input = record();
        let line = counted_line(&input, MAX_COUNTED_LINE_BYTES).unwrap();
        let mut tracker = TrafficTracker::new();
        tracker.observe_counted(&parse_counted_line(&line, scope()).unwrap()).unwrap();
        let mut direct = TrafficTracker::new();
        direct.observe(1, &input).unwrap();
        assert_eq!(tracker.snapshot().unwrap(), direct.snapshot().unwrap());
        let text = String::from_utf8(line).unwrap();
        for invalid in [
            text.replacen("{", "{\"extra\":1,", 1),
            text.replacen("{", "{\"bytes\":2,", 1),
            text.replace("\"bytes_basis\":\"measured\"", "\"bytes_basis\":\"unavailable\""),
            text.replace("\"bytes\":1000,", ""),
            text.replace("\"packets\":10", "\"packets\":null"),
            text.replace("\"bytes\":1000", "\"bytes\":1.0"),
            text.replace("\"proto\":\"TCP\"", "\"proto\":\"UDP\""),
            text.replace("\"direction\":\"missing\"", "\"direction\":\"inbound\""),
            text.replace("\"direction\":\"missing\"", "\"direction\":{\"missing\":null}"),
        ] {
            assert_eq!(parse_counted_line(invalid.as_bytes(), scope()).unwrap_err(), "traffic_counted_invalid");
        }
        let mut other = scope();
        other.exporter = "192.0.2.2:2055".parse().unwrap();
        assert_eq!(parse_counted_line(text.as_bytes(), other).unwrap_err(), "traffic_sampler_mismatch");
        let mut ipv6 = input;
        ipv6.exporter.ip = "fe80::1".parse().unwrap();
        let ipv6_line = counted_line(&ipv6, MAX_COUNTED_LINE_BYTES).unwrap();
        let mut ipv6_scope = scope();
        ipv6_scope.exporter = "[fe80::1%7]:2055".parse().unwrap();
        let parsed = parse_counted_line(&ipv6_line, ipv6_scope).unwrap();
        assert_eq!(parsed.key.exporter, ipv6_scope.exporter);
    }

    #[test]
    fn traffic_import_rejects_record_and_line_caps_before_returning_snapshot() {
        let line = counted_line(&record(), MAX_COUNTED_LINE_BYTES).unwrap();
        let mut input = line.clone();
        input.extend_from_slice(&line);
        assert_eq!(
            summarize_counted(&mut Cursor::new(&input), scope(), 1).unwrap_err(),
            "traffic_record_limit_exceeded",
        );
        assert_eq!(
            summarize_counted(&mut Cursor::new(&input), scope(), 0).unwrap_err(),
            "traffic_record_limit_invalid",
        );
        assert_eq!(
            summarize_counted(&mut Cursor::new(&input), scope(), MAX_IMPORT_RECORDS + 1).unwrap_err(),
            "traffic_record_limit_invalid",
        );
        let snapshot = summarize_counted(&mut BufReader::with_capacity(7, Cursor::new(&input)), scope(), 2).unwrap();
        assert_eq!(snapshot.records_seen, 2);
        let oversized = vec![b' '; MAX_COUNTED_LINE_BYTES + 1];
        assert_eq!(
            summarize_counted(&mut BufReader::with_capacity(7, Cursor::new(oversized)), scope(), 1).unwrap_err(),
            "traffic_line_limit_exceeded",
        );
        let mut exact = line;
        exact.pop();
        exact.resize(MAX_COUNTED_LINE_BYTES, b' ');
        assert_eq!(summarize_counted(&mut Cursor::new(exact), scope(), 1).unwrap().records_seen, 1);
    }
}
